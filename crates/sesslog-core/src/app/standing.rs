//! Where the derived tags of a service stand, and what a client was told of it.
//!
//! The hosted service brings the derived tags of the entries it holds in line
//! with the rules of its binary, in a task of its own. [`TagsStanding`] is the
//! one value that task decides and keeps in memory; the service tells it, and
//! nothing in the service acts on it. [`TagsTold`] is what a client has heard
//! of it, which can be nothing: the text on the wire and the meaning of a
//! missing header are in [`infra::wire`](crate::infra::wire).

/// Where the derived tags of a service stand. The task that brings them in line
/// is the only code that decides it.
///
/// The cases are ordered from the one that says least to the one that says
/// most: a value later in the order is a stronger statement that the tags are
/// in line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TagsStanding {
    /// The task has not been through everything since the service started.
    NotThrough,
    /// A pass of the task found something behind.
    Changing,
    /// The last pass of the task found nothing behind.
    Current,
}

/// What a client was told of [`TagsStanding`] by the answer of a search or of
/// the route.
///
/// Its order, weakest first, is [`TagsTold::NotSaid`],
/// `Said(NotThrough)`, `Said(Changing)`, `Said(Current)`, so the weakest of
/// several answers is their minimum. [`TagsTold::is_current`] is the one test
/// of whether the tags were said to be current.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TagsTold {
    /// The answer did not say: a service older than this, or a text this
    /// client does not know. It is no claim that the tags are current.
    NotSaid,
    /// The answer said where the tags stand.
    Said(TagsStanding),
}

impl TagsTold {
    /// Whether the answer said that the tags are current. Nothing else is
    /// current: not an answer that said nothing, and not one that said less.
    pub fn is_current(self) -> bool {
        self == TagsTold::Said(TagsStanding::Current)
    }
}
