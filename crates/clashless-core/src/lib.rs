//! Core building blocks for Clashless.
//!
//! Phase 0 only needs a small part of the future core: the normalized event
//! model, an iCalendar (ICS) parser with recurrence expansion for the Proton
//! share link, and meeting-link detection for Teams, Meet and Zoom. These are
//! written so that Phase 1 can build on them rather than throw them away.

pub mod event;
pub mod ics;
pub mod links;
pub mod tz;

pub use event::{Busy, Event, EventStatus, Source, When, Window};
pub use links::{MeetingLink, Provider, find_meeting_link};
