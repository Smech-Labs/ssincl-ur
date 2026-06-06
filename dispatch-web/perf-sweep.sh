#!/bin/bash
# perf-sweep.sh -- time every dispatch-web endpoint against a running
# instance and print a table. Re-run as the recipe count grows to spot
# scaling regressions; diff the output between runs.
#
# Usage: ./perf-sweep.sh [base-url] [data-dir]
#   base-url defaults to http://127.0.0.1:8081
#   data-dir defaults to the URLINUX_DATA_ROOT the instance serves;
#            used only for the scale-context block (pkg-meta counts).
set -u
B="${1:-http://127.0.0.1:8081}"
D="${2:-/data}"
ITER=3

t() {
    local ep="$1"
    printf '%-44s ' "$ep"
    for _ in $(seq $ITER); do
        curl -s --max-time 30 -o /dev/null -w '%{time_total} ' "$B$ep"
    done
    curl -s --max-time 30 -o /dev/null -w '[%{size_download}B %{http_code}]\n' "$B$ep"
}

echo "== scale context ($D) =="
if [ -d "$D/repo" ]; then
    for r in "$D"/repo/*/; do
        printf '%-28s %s pkg-meta\n' "$(basename "$r")" \
            "$(find "$r" -name pkg-meta 2>/dev/null | wc -l)"
    done
    printf '%-28s %s jobs\n' "scratch-jobs" "$(ls "$D/repo/scratch" 2>/dev/null | wc -l)"
fi
[ -f "$D/designer/journal.sqlite" ] && \
    printf '%-28s %s bytes\n' "designer-journal" "$(stat -c %s "$D/designer/journal.sqlite")"

echo
echo "== local views =="
for ep in /local/catalog /local/designer /local/designer/run-index \
          /local/packages /local/scratch /local/stages /local/trust \
          /local/repos /local/runs /local/diskfree; do
    t "$ep"
done

echo
echo "== proxied APIs =="
for ep in /api/v1/converge/status /api/v1/jobs /api/v1/runs \
          /api/v1/registries /api/v1/slots '/api/v1/audit?limit=200'; do
    t "$ep"
done

echo
echo "== drill-downs (sampled) =="
# Largest package by total pkg-meta bytes in the first TUF repo found.
repo=$(curl -s "$B/local/repos" | python3 -c 'import json,sys
d=json.load(sys.stdin)
rs=d.get("repos",[])
print(rs[0]["name"] if rs else "")' 2>/dev/null)
if [ -n "$repo" ] && [ -d "$D/repo/$repo/pkgs" ]; then
    big=$(for p in "$D/repo/$repo"/pkgs/*/; do
        s=$(find "$p" -name pkg-meta -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}')
        echo "$s $(basename "$p")"
    done | sort -rn | head -1 | cut -d' ' -f2)
    nvr=$(find "$D/repo/$repo/pkgs/$big" -name pkg-meta 2>/dev/null | head -1 | \
        sed -E 's|.*/([^/]+)/([0-9]+)/[^/]+/pkg-meta|\1/\2|')
    [ -n "$nvr" ] && t "/local/packages/$big/$nvr/contents?repo=$repo"
fi
job=$(ls -t "$D/repo/scratch" 2>/dev/null | head -1)
if [ -n "$job" ]; then
    m=$(find "$D/repo/scratch/$job" -name pkg-meta 2>/dev/null | head -1)
    if [ -n "$m" ]; then
        # pkgs/<name>/<sub...>/<ver>/<rel>/<arch>/pkg-meta -> name/ver/rel
        nvr=$(echo "$m" | sed -E "s|.*/scratch/$job/pkgs/([^/]+)/.*/([^/]+)/([0-9]+)/[^/]+/pkg-meta|\1/\2/\3|")
        t "/local/packages/$nvr/contents?scratch=$job"
    fi
fi
tid=$(curl -s "$B/local/designer" | python3 -c 'import json,sys
d=json.load(sys.stdin)
ts=[t for c in d.get("closures",[]) for t in c.get("targets",[])]
print(ts[0]["id"] if ts else "")' 2>/dev/null)
[ -n "$tid" ] && t "/local/designer/targets/$tid"
