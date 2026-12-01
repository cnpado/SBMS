pub mod capture_routing;
pub mod config;
pub mod control;
mod controller;
pub mod diagnostics;
pub mod display;
pub mod geometry;
pub mod gpu_adapter;
mod gpu_preference;
mod gpu_renderer;
mod input;
pub mod launch_broker;
pub mod limits;
pub mod mapping;
pub mod renderer;
pub mod session_gate;
pub mod ui;
pub mod virtual_display;
mod win32_flyout;
mod win32_tray;
mod window_migration;

// The hardened fork is local-only. Do not start updater or remote streaming services.
pub(crate) const ENABLE_REMOTE_STREAMING: bool = false;
