//! The question `held` and its answer as the hosted service and its client
//! write them: the bodies of `POST /v1/entries:held`, and the limit of the
//! question's body.
//!
//! As with [`super::wire`], each form is written once, here, and the service and
//! the client both read it from here.
//!
//! # The bodies
//!
//! ```text
//! question  {"vault":"<uuid>","entry_ids":["<base64url>", ...]}
//! answer    {"vault":"<uuid>","count":<n>,"held":"<base64url of a bitmap>"}
//! ```
//!
//! - The question names the vault it is asked of, and the identifiers of an
//!   [`EntryIdSet`] in the set's order, each in the stream format's text for
//!   binary ([`binary_to_text`]). The service refuses a question of another
//!   vault than its key's with `403 wrong_vault`.
//! - The answer names the vault and the count of identifiers asked. Its bitmap
//!   has one bit for each identifier, in the order asked: the bit `i % 8` (the
//!   lowest first) of the byte `i / 8` is set when the vault holds the `i`th
//!   identifier. The bits past the count are zero. The bitmap is only of the
//!   wire: [`holding_from_answer`] reads it into a [`Holding`] against the set
//!   that was sent.
//!
//! # The limit
//!
//! [`HELD_BODY_LIMIT`] is the most bytes of a question's body the service
//! reads. It is derived from [`QUESTION_MAX_IDS`], with room for whitespace, and
//! is not a setting: a setting could fall below what the client sends and fail
//! every run.
//!
//! # Errors
//!
//! Each reader returns a fixed text that names the rule the body breaks and
//! never quotes the body.

use serde::{Deserialize, Serialize};

use crate::app::{EntryIdSet, Holding, QUESTION_MAX_IDS};
use crate::domain::{EntryId, VaultId};

use super::stream::{binary_from_text, binary_to_text};

/// The most bytes one identifier takes in a question's body: 43 characters of
/// text, its two quotes and a comma, with room for some whitespace.
const ID_BOUND: usize = 64;

/// The most bytes of a question's body besides its identifiers.
const QUESTION_REST_BOUND: usize = 1024;

/// The most bytes of a question's body the service reads: some 625 KiB.
pub const HELD_BODY_LIMIT: usize = QUESTION_REST_BOUND + QUESTION_MAX_IDS * ID_BOUND;

/// The body of a question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldQuestionBody {
    /// The vault asked, as its text.
    pub vault: String,
    /// The identifiers asked, in the order of the set.
    pub entry_ids: Vec<String>,
}

/// The body of an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldAnswerBody {
    /// The vault answered, as its text.
    pub vault: String,
    /// How many identifiers were asked.
    pub count: usize,
    /// The bitmap of the held identifiers, as base64url text.
    pub held: String,
}

/// The question of `ids` of `vault`.
pub fn question_body(vault: VaultId, ids: &EntryIdSet) -> HeldQuestionBody {
    HeldQuestionBody {
        vault: vault.to_string(),
        entry_ids: ids
            .ids()
            .iter()
            .map(|id| binary_to_text(id.as_array()))
            .collect(),
    }
}

/// The vault and the set a question asks about.
///
/// # Errors
///
/// A fixed text when the vault or an identifier is not one, or the
/// identifiers are not a set ([`EntryIdSet::new`]).
pub fn question_from_body(body: &HeldQuestionBody) -> Result<(VaultId, EntryIdSet), &'static str> {
    let vault: VaultId = body
        .vault
        .parse()
        .map_err(|_| "the vault of the question is not a vault identifier")?;
    let ids = body
        .entry_ids
        .iter()
        .map(|text| {
            let bytes = binary_from_text(text)
                .map_err(|_| "an identifier of the question is not base64url text")?;
            EntryId::try_from(bytes.as_slice())
                .map_err(|_| "an identifier of the question is not 32 bytes")
        })
        .collect::<Result<Vec<EntryId>, &'static str>>()?;
    let set = EntryIdSet::new(ids).map_err(
        |_| "the identifiers of the question are not a set of 1 to 10000 without a repeat",
    )?;
    Ok((vault, set))
}

/// The answer to the question of `ids` of `vault`: the bitmap of what `holding`
/// holds.
pub fn answer_body(vault: VaultId, ids: &EntryIdSet, holding: &Holding) -> HeldAnswerBody {
    let mut bitmap = vec![0_u8; ids.count().div_ceil(8)];
    for (i, id) in ids.ids().iter().enumerate() {
        if holding.holds(id) {
            bitmap[i / 8] |= 1 << (i % 8);
        }
    }
    HeldAnswerBody {
        vault: vault.to_string(),
        count: ids.count(),
        held: binary_to_text(&bitmap),
    }
}

/// What the answer says `vault` holds of `ids`, the set that was sent.
///
/// # Errors
///
/// A fixed text when the answer names another vault, another count, or a
/// bitmap that is not one of that count.
pub fn holding_from_answer(
    answer: &HeldAnswerBody,
    vault: VaultId,
    ids: &EntryIdSet,
) -> Result<Holding, &'static str> {
    if answer.vault != vault.to_string() {
        return Err("the answer is of another vault than the one asked");
    }
    if answer.count != ids.count() {
        return Err("the answer counts another number of identifiers than were asked");
    }
    let bitmap =
        binary_from_text(&answer.held).map_err(|_| "the bitmap of the answer is not base64url")?;
    if bitmap.len() != ids.count().div_ceil(8) {
        return Err("the bitmap of the answer is not as long as the identifiers asked");
    }
    let past = ids.count() % 8;
    if past != 0 && bitmap.last().is_some_and(|last| last >> past != 0) {
        return Err("the bitmap of the answer sets a bit past the identifiers asked");
    }
    let held = ids
        .ids()
        .iter()
        .enumerate()
        .filter(|(i, _)| bitmap[i / 8] & (1 << (i % 8)) != 0)
        .map(|(_, id)| *id);
    Holding::from_rows(ids, held).map_err(|_| "the answer names an identifier that was not asked")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> EntryId {
        EntryId::from_array([n; EntryId::LEN])
    }

    fn vault(n: u8) -> VaultId {
        VaultId::from_array([n; VaultId::LEN])
    }

    fn set(ns: &[u8]) -> EntryIdSet {
        EntryIdSet::new(ns.iter().map(|&n| id(n)).collect()).unwrap()
    }

    #[test]
    fn a_question_goes_and_comes_back_as_the_same_vault_and_set() {
        let asked = set(&[3, 1, 2]);
        let body = question_body(vault(7), &asked);
        assert_eq!(body.entry_ids.len(), 3);
        let (read_vault, read_set) = question_from_body(&body).unwrap();
        assert_eq!(read_vault, vault(7));
        assert_eq!(read_set, asked);
    }

    #[test]
    fn a_question_that_is_not_a_set_is_refused() {
        let mut body = question_body(vault(7), &set(&[1, 2]));
        body.entry_ids.push(body.entry_ids[0].clone());
        assert!(question_from_body(&body).is_err(), "a repeat");
        body.entry_ids.clear();
        assert!(question_from_body(&body).is_err(), "empty");
        let mut body = question_body(vault(7), &set(&[1]));
        body.entry_ids[0] = "not base64!".to_owned();
        assert!(question_from_body(&body).is_err(), "not base64url");
        body.entry_ids[0] = binary_to_text(&[1, 2, 3]);
        assert!(question_from_body(&body).is_err(), "not 32 bytes");
        let mut body = question_body(vault(7), &set(&[1]));
        body.vault = "not a vault".to_owned();
        assert!(question_from_body(&body).is_err(), "not a vault");
    }

    #[test]
    fn the_answer_is_a_bitmap_in_the_order_asked_and_reads_back() {
        let asked = set(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let holding = Holding::from_rows(&asked, [id(2), id(9)]).unwrap();
        let answer = answer_body(vault(7), &asked, &holding);
        assert_eq!(answer.count, 9);
        // The bit 1 of the first byte, the bit 0 of the second.
        assert_eq!(
            binary_from_text(&answer.held).unwrap(),
            [0b0000_0010, 0b0000_0001]
        );
        let read = holding_from_answer(&answer, vault(7), &asked).unwrap();
        assert_eq!(read, holding);
    }

    #[test]
    fn an_answer_of_another_vault_count_or_bitmap_is_refused() {
        let asked = set(&[1, 2, 3]);
        let holding = Holding::from_rows(&asked, [id(1)]).unwrap();
        let answer = answer_body(vault(7), &asked, &holding);
        assert!(
            holding_from_answer(&answer, vault(8), &asked).is_err(),
            "vault"
        );
        let mut wrong = answer.clone();
        wrong.count = 4;
        assert!(
            holding_from_answer(&wrong, vault(7), &asked).is_err(),
            "count"
        );
        let mut wrong = answer.clone();
        wrong.held = binary_to_text(&[0b0000_1001]);
        assert!(
            holding_from_answer(&wrong, vault(7), &asked).is_err(),
            "a bit past the count"
        );
        let mut wrong = answer;
        wrong.held = binary_to_text(&[1, 0]);
        assert!(
            holding_from_answer(&wrong, vault(7), &asked).is_err(),
            "length"
        );
    }

    #[test]
    fn the_body_limit_holds_the_largest_question() {
        let largest = EntryIdSet::new(
            (0..QUESTION_MAX_IDS)
                .map(|n| {
                    let mut bytes = [0xFF; EntryId::LEN];
                    bytes[..8].copy_from_slice(&u64::try_from(n).unwrap().to_le_bytes());
                    EntryId::from_array(bytes)
                })
                .collect(),
        )
        .unwrap();
        let body = serde_json::to_vec(&question_body(vault(7), &largest)).unwrap();
        assert!(body.len() <= HELD_BODY_LIMIT, "{} bytes", body.len());
    }
}
