//! `dispatch-web` -- browser-facing surface for the dispatch daemon.
//!
//! Listens on a loopback TCP port, serves a static read-only SPA at
//! `/`, and (post-scaffold) reverse-proxies `/api/v1/*` and the SSE
//! endpoints to the dispatcher's Unix domain socket. The daemon
//! stays UDS-only.
//!
//! Spec: `docs/components/dispatch-web.md`.

mod assets;
mod blessed;
mod catalog;
mod config;
mod data_dir;
mod designer;
mod diskfree;
mod error;
mod federation;
mod host_guard;
mod images;
mod memo;
mod mint;
mod package_tests;
mod packages;
mod paths;
mod proxy;
mod recipe_nvr;
mod reference;
mod repos;
mod scratch;
mod search;
mod server;
mod sets;
mod sonames;
mod stages;
mod supply_chain;
mod topology;
mod trust;
mod upstreams;

pub use blessed::{BlessedView, LocalBlessed};
pub use catalog::{CatalogView, LocalCatalog};
pub use federation::{CacheStatsView, FederationBaseView, FederationView, LocalFederation};
pub use config::{Config, load_config};
pub use data_dir::{ResolvedDataDir, TokenSource, resolve_data_dir};
pub use designer::{DesignerView, LocalDesigner};
pub use diskfree::{DiskFreeView, LocalDiskFree};
pub use error::Error;
pub use mint::mint_viewer_token;
pub use package_tests::{LocalTests, TestsView};
pub use images::{ImagesView, LocalImages};
pub use packages::{LocalPackages, PackagesView};
pub use paths::{LocalPaths, PathsView};
pub use recipe_nvr::{RecipeNvr, load_nvr};
pub use repos::{LocalRepos, ReposView};
pub use scratch::{LocalScratch, ScratchView};
pub use search::{LocalSearch, SearchView};
pub use sets::{LocalSets, SetsView};
pub use server::Server;
pub use stages::{LocalStages, StageChainView};
pub use trust::{LocalTrust, TrustView};
pub use upstreams::{Counts, LocalUpstreams, UpstreamRow, UpstreamsView};
