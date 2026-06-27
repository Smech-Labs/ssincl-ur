import { build } from "esbuild";

await build({
  entryPoints: ["src/index.ts"],
  bundle: true,
  format: "iife",
  globalName: "RecipeEditor",
  outfile: "../static/editor.js",
  target: ["es2020"],
  minify: true,
  sourcemap: false,
  legalComments: "none",
});

console.log("built ../static/editor.js");
