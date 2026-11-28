/* SPDX-FileCopyrightText: (c) 2019-2026 Nadim Kobeissi <nadim@symbolic.software>
 * SPDX-License-Identifier: GPL-3.0-only */

use std::ops::Range;
use std::sync::Arc;

use crate::syntax::{Query, QueryKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mention {
	Term,
	Principal,
	Primitive,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Prose {
	text: String,
	mentions: Vec<(Range<usize>, Mention)>,
}

impl Prose {
	fn mention(kind: Mention, text: impl std::fmt::Display) -> Prose {
		let text = text.to_string();
		Prose {
			mentions: vec![(0..text.len(), kind)],
			text,
		}
	}

	pub(crate) fn term(text: impl std::fmt::Display) -> Prose {
		Prose::mention(Mention::Term, text)
	}

	pub(crate) fn principal(text: impl std::fmt::Display) -> Prose {
		Prose::mention(Mention::Principal, text)
	}

	pub(crate) fn primitive(text: impl std::fmt::Display) -> Prose {
		Prose::mention(Mention::Primitive, text)
	}

	pub(crate) fn join(pieces: &[Prose], separator: &str) -> Prose {
		let mut out = Prose::default();
		for (i, piece) in pieces.iter().enumerate() {
			if i > 0 {
				separator.put(&mut out);
			}
			piece.put(&mut out);
		}
		out
	}

	pub(crate) fn pieces(&self) -> Vec<(Option<Mention>, &str)> {
		let mut out = Vec::new();
		let mut at = 0;
		for (range, kind) in &self.mentions {
			if at < range.start {
				out.push((None, &self.text[at..range.start]));
			}
			out.push((Some(*kind), &self.text[range.clone()]));
			at = range.end;
		}
		if at < self.text.len() {
			out.push((None, &self.text[at..]));
		}
		out
	}
}

impl std::ops::Deref for Prose {
	type Target = str;

	fn deref(&self) -> &str {
		&self.text
	}
}

impl From<String> for Prose {
	fn from(text: String) -> Prose {
		Prose {
			text,
			mentions: Vec::new(),
		}
	}
}

impl From<&str> for Prose {
	fn from(text: &str) -> Prose {
		Prose::from(text.to_string())
	}
}

impl serde::Serialize for Prose {
	fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.serialize_str(&self.text)
	}
}

pub(crate) trait Piece {
	fn put(&self, into: &mut Prose);
}

impl Piece for str {
	fn put(&self, into: &mut Prose) {
		into.text.push_str(self);
	}
}

impl Piece for Prose {
	fn put(&self, into: &mut Prose) {
		let at = into.text.len();
		into.text.push_str(&self.text);
		into.mentions.extend(
			self.mentions
				.iter()
				.map(|(range, kind)| (range.start + at..range.end + at, *kind)),
		);
	}
}

pub(crate) const fn holes(template: &str) -> usize {
	let bytes = template.as_bytes();
	let mut found = 0;
	let mut at = 0;
	while at + 1 < bytes.len() {
		if bytes[at] == b'{' && bytes[at + 1] == b'}' {
			found += 1;
			at += 1;
		}
		at += 1;
	}
	found
}

macro_rules! prose {
	($template:literal $(, $piece:expr)* $(,)?) => {{
		use $crate::verify::result::Piece as _;
		const _: () = assert!(
			$crate::verify::result::holes($template)
				== <[&str]>::len(&[$(stringify!($piece)),*]),
			"a sentence takes one piece for each hole of its template"
		);
		let mut parts = $template.split("{}");
		let mut out = $crate::verify::result::Prose::default();
		parts.next().unwrap_or_default().put(&mut out);
		$(
			($piece).put(&mut out);
			parts.next().unwrap_or_default().put(&mut out);
		)*
		out
	}};
}
pub(crate) use prose;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScenarioSummary {
	pub principal: Arc<str>,
	pub bindings: Vec<(Arc<str>, Arc<str>)>,
	pub corrupt_from: Option<i32>,
}

pub(crate) fn peer_description(corrupt_from: Option<i32>) -> String {
	match corrupt_from {
		None => "honest peer".to_string(),
		Some(0) => "corrupt peer".to_string(),
		Some(phase) => format!("peer corrupt from phase {phase}"),
	}
}

impl std::fmt::Display for ScenarioSummary {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}[", self.principal)?;
		for (i, (target, value)) in self.bindings.iter().enumerate() {
			if i > 0 {
				write!(f, ", ")?;
			}
			write!(f, "{target} = {value}")?;
		}
		write!(f, "]")
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepKind {
	Derive,
	Idle,
	Drop,
	Mutations,
	Replay,
	Received,
	Gate,
	Static,
	Resolves,
}

impl StepKind {
	pub(crate) fn name(self) -> &'static str {
		match self {
			StepKind::Derive => "derive",
			StepKind::Idle => "idle",
			StepKind::Drop => "drop",
			StepKind::Mutations => "mutations",
			StepKind::Replay => "replay",
			StepKind::Received => "received",
			StepKind::Gate => "gate",
			StepKind::Static => "static",
			StepKind::Resolves => "resolves",
		}
	}
}

impl serde::Serialize for StepKind {
	fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.serialize_str(self.name())
	}
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct TraceStep {
	pub kind: StepKind,
	pub text: Prose,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub sender: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub recipient: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub principal: Option<String>,
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub values: Vec<TraceValue>,
}

impl TraceStep {
	pub(crate) fn new(kind: StepKind, text: Prose) -> TraceStep {
		TraceStep {
			kind,
			text,
			sender: None,
			recipient: None,
			principal: None,
			values: vec![],
		}
	}
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct TraceValue {
	pub name: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub installed: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub was: Option<String>,
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub guarded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Truncation {
	TermDepth,
}

impl Truncation {
	pub(crate) fn name(self) -> &'static str {
		match self {
			Truncation::TermDepth => "term depth",
		}
	}
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Envelope {
	pub sessions: u8,
	pub truncations: Vec<Truncation>,
}

impl Envelope {
	pub(crate) fn exhausted(&self) -> bool {
		self.truncations.is_empty()
	}

	pub(crate) fn summary(&self) -> String {
		if self.exhausted() {
			return format!(
				"search exhausted at {} session{}",
				self.sessions,
				crate::util::text::plural(self.sessions.into())
			);
		}
		let reasons: Vec<&str> = self.truncations.iter().map(|t| t.name()).collect();
		format!("search truncated: {}", reasons.join(", "))
	}

	pub(crate) fn qualifier(&self) -> String {
		format!("  [{}]", self.summary())
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Subtype {
	AttackerSuppliedValue,
	DuplicateAcceptance,
	ReplayableFirstFlight,
}

impl Subtype {
	pub(crate) fn name(self) -> &'static str {
		match self {
			Subtype::AttackerSuppliedValue => "attacker-supplied value",
			Subtype::DuplicateAcceptance => "duplicate acceptance",
			Subtype::ReplayableFirstFlight => {
				"duplicate acceptance: no recipient-generated context"
			}
		}
	}

	pub(crate) fn qualifier(self) -> String {
		format!("  [{}]", self.name())
	}
}

#[derive(Clone, Debug)]
pub(crate) struct VerifyResult {
	pub query: Query,
	pub query_index: usize,
	pub resolved: bool,
	pub envelope: Envelope,
	pub summary: String,
	pub conclusion: Prose,
	pub subtype: Option<Subtype>,
	pub trace: Vec<String>,
	pub steps: Vec<TraceStep>,
	pub options: Vec<QueryOptionResult>,
	pub variants: Vec<Query>,
}

impl VerifyResult {
	pub(crate) fn new(query: &Query, query_index: usize) -> Self {
		VerifyResult {
			query: query.clone(),
			query_index,
			resolved: false,
			envelope: Envelope::default(),
			summary: String::new(),
			conclusion: Prose::default(),
			subtype: None,
			trace: vec![],
			steps: vec![],
			options: vec![],
			variants: vec![],
		}
	}

	pub(crate) fn set_summary(
		&mut self,
		mutated_info: &str,
		steps: Vec<TraceStep>,
		conclusion: Prose,
	) {
		self.trace = mutated_info
			.lines()
			.map(str::trim)
			.filter(|line| !line.is_empty())
			.map(str::to_string)
			.collect();
		self.steps = steps;
		self.summary = crate::console::result_summary(mutated_info, &conclusion, &self.options);
		self.conclusion = conclusion;
	}

	pub(crate) fn results_code(results: &[VerifyResult]) -> String {
		let mut code = String::with_capacity(results.len() * 2);
		for r in results {
			code.push(match r.query.kind {
				QueryKind::Confidentiality => 'c',
				QueryKind::Authentication => 'a',
				QueryKind::Freshness => 'f',
				QueryKind::Unlinkability => 'u',
				QueryKind::Equivalence => 'e',
			});
			code.push(if r.resolved { '1' } else { '0' });
		}
		code
	}
}

#[derive(Clone, Debug)]
pub(crate) struct QueryOptionResult {
	pub summary: Prose,
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_sentence_reads_as_format_writes_it_and_keeps_what_it_names() {
		let route = prose!(
			"{} to {}",
			Prose::principal("Alice"),
			Prose::principal("Bob#2")
		);
		let line = prose!(
			"{} replaces {} (sent by {}) with {}.",
			Prose::principal("Attacker"),
			Prose::term("ga"),
			route,
			Prose::term("PUBKEY(nil)")
		);
		assert_eq!(
			&*line,
			format!(
				"Attacker replaces {} (sent by {} to {}) with {}.",
				"ga", "Alice", "Bob#2", "PUBKEY(nil)"
			)
		);
		assert_eq!(
			line.pieces(),
			[
				(Some(Mention::Principal), "Attacker"),
				(None, " replaces "),
				(Some(Mention::Term), "ga"),
				(None, " (sent by "),
				(Some(Mention::Principal), "Alice"),
				(None, " to "),
				(Some(Mention::Principal), "Bob#2"),
				(None, ") with "),
				(Some(Mention::Term), "PUBKEY(nil)"),
				(None, "."),
			]
		);
	}

	#[test]
	fn a_word_is_a_term_only_where_the_sentence_names_one() {
		let line = prose!(
			"{} is handed {} by a leaks declaration in {}, and {}'s {} passes.",
			Prose::principal("Attacker"),
			Prose::term("a"),
			Prose::principal("Alice"),
			Prose::principal("Bob"),
			Prose::term("s")
		);
		assert_eq!(
			&*line,
			"Attacker is handed a by a leaks declaration in Alice, and Bob's s passes."
		);
		let terms: Vec<&str> = line
			.pieces()
			.into_iter()
			.filter(|(mention, _)| *mention == Some(Mention::Term))
			.map(|(_, piece)| piece)
			.collect();
		assert_eq!(terms, ["a", "s"]);
		assert!(
			line.pieces()
				.contains(&(None, " by a leaks declaration in "))
		);
		assert!(line.pieces().contains(&(None, "'s ")));
	}

	#[test]
	fn plain_words_and_joined_lists_name_only_their_items() {
		let list = Prose::join(&[Prose::term("x"), Prose::term("HASH(y)")], ", ");
		let line = prose!(
			"{} applies {} to {} under the {}.",
			Prose::principal("Attacker"),
			Prose::primitive("AEAD_DEC"),
			list,
			"key and nonce"
		);
		assert_eq!(
			&*line,
			"Attacker applies AEAD_DEC to x, HASH(y) under the key and nonce."
		);
		assert_eq!(
			line.pieces(),
			[
				(Some(Mention::Principal), "Attacker"),
				(None, " applies "),
				(Some(Mention::Primitive), "AEAD_DEC"),
				(None, " to "),
				(Some(Mention::Term), "x"),
				(None, ", "),
				(Some(Mention::Term), "HASH(y)"),
				(None, " under the key and nonce."),
			]
		);
		assert_eq!(
			Prose::from("no names here").pieces(),
			[(None, "no names here")]
		);
		assert!(Prose::default().pieces().is_empty());
	}

	#[test]
	fn prose_serializes_as_its_text_and_nothing_else() {
		let line = prose!(
			"{} is obtained by {}.",
			Prose::term("m"),
			Prose::principal("Attacker")
		);
		assert_eq!(
			serde_json::to_string(&line).expect("serializes"),
			"\"m is obtained by Attacker.\""
		);
	}

	#[test]
	fn a_template_has_one_hole_per_piece() {
		assert_eq!(holes("no hole"), 0);
		assert_eq!(holes("{}'s {} passes \u{2014} {}{}"), 4);
		assert_eq!(holes("{ } and } {"), 0);
	}
}
