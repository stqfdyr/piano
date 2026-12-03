//! The request pipeline, as a pingora `ProxyHttp` implementation.

#![forbid(unsafe_code)]

pub mod follow;
pub mod headers;
mod image;
mod media;
mod memo;
mod reach;
mod relay;
pub mod report;
pub mod rewrite;
pub mod route;
mod sites;
mod stop;

pub use image::{ImageStats, Images, Purged};
pub use media::HEDGE_AFTER;
pub use reach::MAX_ATTEMPTS;
pub use relay::{Ctx, Relay};
pub use sites::{Mounts, Policy, Site, SiteError, Sites};
pub use stop::{Stop, TERMINATED};
