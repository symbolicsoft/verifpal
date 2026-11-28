/* SPDX-FileCopyrightText: (c) 2019-2026 Nadim Kobeissi <nadim@symbolic.software>
 * SPDX-License-Identifier: GPL-3.0-only */

use crate::report::template::escaped_tex;
use crate::verify::{Mention, Prose};

enum Term {
	Const {
		name: String,
		session: Option<String>,
		scenario: Option<String>,
		guarded: bool,
	},
	App {
		name: String,
		capabilities: Vec<String>,
		checked: bool,
		projection: Option<String>,
		arguments: Vec<Term>,
	},
}

struct Scan<'a> {
	src: &'a [u8],
	at: usize,
}

impl<'a> Scan<'a> {
	fn new(src: &'a str) -> Scan<'a> {
		Scan {
			src: src.as_bytes(),
			at: 0,
		}
	}

	fn peek(&self) -> Option<u8> {
		self.src.get(self.at).copied()
	}

	fn eat(&mut self, c: u8) -> bool {
		if self.peek() == Some(c) {
			self.at += 1;
			return true;
		}
		false
	}

	fn skip_spaces(&mut self) {
		while self.peek() == Some(b' ') {
			self.at += 1;
		}
	}

	fn word(&mut self) -> Option<String> {
		let start = self.at;
		while matches!(self.peek(), Some(c) if is_name_byte(c)) {
			self.at += 1;
		}
		(self.at > start).then(|| String::from_utf8_lossy(&self.src[start..self.at]).into_owned())
	}

	fn done(&self) -> bool {
		self.at >= self.src.len()
	}
}

fn is_name_byte(c: u8) -> bool {
	c.is_ascii_alphanumeric() || c == b'_'
}

fn is_primitive(name: &str) -> bool {
	crate::primitive::names()
		.iter()
		.any(|known| known.eq_ignore_ascii_case(name))
}

fn parse(text: &str) -> Option<Term> {
	let mut scan = Scan::new(text.trim());
	let term = parse_term(&mut scan)?;
	scan.done().then_some(term)
}

fn parse_term(scan: &mut Scan) -> Option<Term> {
	if scan.eat(b'[') {
		let inner = parse_term(scan)?;
		if !scan.eat(b']') {
			return None;
		}
		return match inner {
			Term::Const {
				name,
				session,
				scenario,
				..
			} => Some(Term::Const {
				name,
				session,
				scenario,
				guarded: true,
			}),
			Term::App { .. } => None,
		};
	}
	let name = scan.word()?;
	if scan.peek() != Some(b'(') && scan.peek() != Some(b'[') {
		return Some(constant(name, scan));
	}
	if !is_primitive(&name) {
		return None;
	}
	let capabilities = parse_capabilities(scan)?;
	if !scan.eat(b'(') {
		return None;
	}
	let mut arguments = Vec::new();
	if !scan.eat(b')') {
		loop {
			arguments.push(parse_term(scan)?);
			scan.skip_spaces();
			if scan.eat(b')') {
				break;
			}
			if !scan.eat(b',') {
				return None;
			}
			scan.skip_spaces();
		}
	}
	let projection = scan.eat(b'|').then(|| scan.word()).flatten();
	let checked = scan.eat(b'?');
	Some(Term::App {
		name,
		capabilities,
		checked,
		projection,
		arguments,
	})
}

fn parse_capabilities(scan: &mut Scan) -> Option<Vec<String>> {
	if !scan.eat(b'[') {
		return Some(Vec::new());
	}
	let mut out = Vec::new();
	loop {
		scan.skip_spaces();
		let mut text = scan.word()?;
		scan.skip_spaces();
		while matches!(scan.peek(), Some(c) if is_name_byte(c)) {
			let word = scan.word()?;
			text.push(' ');
			text.push_str(&word);
			scan.skip_spaces();
		}
		out.push(text);
		if scan.eat(b']') {
			return Some(out);
		}
		if !scan.eat(b',') {
			return None;
		}
	}
}

fn constant(name: String, scan: &mut Scan) -> Term {
	let mut session = None;
	let mut scenario = None;
	loop {
		match scan.peek() {
			Some(b'#') => {
				scan.at += 1;
				session = scan.word().or(Some(String::new()));
			}
			Some(b'@') => {
				scan.at += 1;
				scenario = scan.word().or(Some(String::new()));
			}
			_ => break,
		}
	}
	Term::Const {
		name,
		session,
		scenario,
		guarded: false,
	}
}

fn split_name(name: &str) -> String {
	name.split('_')
		.map(escaped_tex)
		.collect::<Vec<String>>()
		.join("\\vpus ")
}

fn render(term: &Term) -> String {
	match term {
		Term::Const {
			name,
			session,
			scenario,
			guarded,
		} => {
			let mut out = format!("\\vpconst{{{}}}", split_name(name));
			if let Some(scenario) = scenario {
				out = format!("\\vpscenario{{{out}}}{{{}}}", escaped_tex(scenario));
			}
			if let Some(session) = session {
				out = format!("\\vpsession{{{out}}}{{{}}}", escaped_tex(session));
			}
			if *guarded {
				out = format!("\\vpguard{{{out}}}");
			}
			out
		}
		Term::App {
			name,
			capabilities,
			checked,
			projection,
			arguments,
		} => {
			let head = head(name);
			let caps = if capabilities.is_empty() {
				String::new()
			} else {
				format!(
					"\\vpcaps{{{}}}",
					capabilities
						.iter()
						.map(|c| escaped_tex(c))
						.collect::<Vec<String>>()
						.join(", ")
				)
			};
			let check = if *checked { "\\vpchecked{}" } else { "" };
			let args = arguments
				.iter()
				.map(render)
				.collect::<Vec<String>>()
				.join(",\\vpsep ");
			let projected = match projection {
				Some(at) => format!("\\vpprojection{{{}}}", escaped_tex(at)),
				None => String::new(),
			};
			format!("{head}{caps}{check}({args}){projected}")
		}
	}
}

fn head(name: &str) -> String {
	match name.split_once('_') {
		Some((lead, tail)) => {
			format!("\\vpprim{{{}}}{{{}}}", escaped_tex(lead), escaped_tex(tail))
		}
		None => format!("\\vpprimo{{{}}}", escaped_tex(name)),
	}
}

pub(crate) fn framed(text: &str) -> Option<String> {
	parse(text).map(|parsed| format!("\\vpterm{{{}}}", render(&parsed)))
}

pub(crate) fn term(text: &str) -> String {
	framed(text).unwrap_or_else(|| format!("\\vpliteral{{{}}}", escaped_tex(text)))
}

pub(crate) fn label(name: &str, guarded: bool, forged: bool) -> String {
	let mut out = term(name);
	if guarded {
		out = format!("\\vpguarded{{{out}}}");
	}
	if forged {
		out = format!("\\vpdagger{{{out}}}");
	}
	out
}

pub(crate) fn prose(text: &Prose) -> String {
	text.pieces()
		.into_iter()
		.map(|(mention, piece)| match mention {
			None => escaped_tex(piece),
			Some(Mention::Term) => term(piece),
			Some(Mention::Principal) => actor(piece),
			Some(Mention::Primitive) => format!("\\vpterm{{{}}}", head(piece)),
		})
		.collect()
}

pub(crate) fn actor(name: &str) -> String {
	format!("\\vpactor{{{}}}", escaped_tex(name))
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::verify::prose;

	fn back(term: &Term) -> String {
		match term {
			Term::Const {
				name,
				session,
				scenario,
				guarded,
			} => {
				let mut out = name.clone();
				if let Some(scenario) = scenario {
					out = format!("{out}@{scenario}");
				}
				if let Some(session) = session {
					out = format!("{out}#{session}");
				}
				if *guarded {
					out = format!("[{out}]");
				}
				out
			}
			Term::App {
				name,
				capabilities,
				checked,
				projection,
				arguments,
			} => {
				let caps = if capabilities.is_empty() {
					String::new()
				} else {
					format!("[{}]", capabilities.join(", "))
				};
				let args = arguments
					.iter()
					.map(back)
					.collect::<Vec<String>>()
					.join(", ");
				let at = match projection {
					Some(at) => format!("|{at}"),
					None => String::new(),
				};
				format!(
					"{name}{caps}({args}){at}{}",
					if *checked { "?" } else { "" }
				)
			}
		}
	}

	#[test]
	fn a_constant_carries_its_session_and_scenario_as_superscripts() {
		let out = term("na#2");
		assert!(out.contains("\\vpsession"), "{out}");
		let out = term("gb@2");
		assert!(out.contains("\\vpscenario"), "{out}");
	}

	#[test]
	fn a_primitive_name_splits_at_its_underscore() {
		let out = term("AEAD_ENC(k, n, m, ad)");
		assert!(out.contains("\\vpprim{AEAD}{ENC}"), "{out}");
		let out = term("HASH(m)");
		assert!(out.contains("\\vpprimo{HASH}"), "{out}");
	}

	#[test]
	fn a_constant_underscore_stays_an_underscore_rather_than_a_subscript() {
		let out = term("g_file_key");
		assert!(out.contains("g\\vpus file\\vpus key"), "{out}");
		assert!(!out.contains("\\vpprim"), "{out}");
	}

	#[test]
	fn a_nested_term_round_trips_through_the_parser() {
		for text in [
			"nil",
			"[ga]",
			"HASH(m)",
			"AEAD_ENC(DH_KEX(PUBKEY(nil), b), n, m, ad)",
			"AEAD_DEC(k, n, e, ad)?",
			"HASH[weak](m)",
			"AEAD_ENC[weak, forgeable from phase 2](k, n, m, ad)",
			"SPLIT(CONCAT(a, b))",
			"na#2",
			"gb@2",
			"g_file_alice_a_key",
		] {
			let parsed = parse(text).unwrap_or_else(|| panic!("{text} did not parse"));
			assert_eq!(back(&parsed), text);
		}
	}

	#[test]
	fn text_the_parser_cannot_read_falls_back_to_escaped_prose() {
		let out = term("not a term at all!");
		assert!(out.starts_with("\\vpliteral{"), "{out}");
		assert!(!out.contains("\\vpconst"), "{out}");
	}

	#[test]
	fn an_unknown_head_is_not_treated_as_a_primitive() {
		assert!(parse("NOTAPRIM(x)").is_none());
	}

	fn attacker() -> Prose {
		Prose::principal("Attacker")
	}

	#[test]
	fn prose_sets_what_the_narrator_named_and_leaves_every_other_word_alone() {
		let out = prose(&prose!(
			"{} replaces {} with {}.",
			Prose::principal("Alice"),
			Prose::term("ga"),
			Prose::term("PUBKEY(nil)")
		));
		assert_eq!(
			out,
			"\\vpactor{Alice} replaces \\vpterm{\\vpconst{ga}} with \\vpterm{\\vpprimo{PUBKEY}(\\vpconst{nil})}."
		);
	}

	#[test]
	fn prose_escapes_the_words_between_its_mentions() {
		assert_eq!(
			prose(&Prose::from("100% of $x_1 & more")),
			"100\\% of \\$x\\_1 \\& more"
		);
	}

	#[test]
	fn prose_sets_a_constant_in_any_copy() {
		let out = prose(&prose!(
			"{} and {} and {} are obtained.",
			Prose::term("clientid"),
			Prose::term("dhe_c@2"),
			Prose::term("dhe_c#2")
		));
		assert!(out.starts_with("\\vpterm{\\vpconst{clientid}}"), "{out}");
		assert!(
			out.contains("\\vpscenario{\\vpconst{dhe\\vpus c}}{2}"),
			"{out}"
		);
		assert!(
			out.contains("\\vpsession{\\vpconst{dhe\\vpus c}}{2}"),
			"{out}"
		);
	}

	#[test]
	fn prose_keeps_a_projection_and_a_threshold_with_their_term() {
		let out = prose(&prose!("it is {}.", Prose::term("HKDF(a, b, c)|1")));
		assert!(out.contains("\\vpprojection{1}"), "{out}");
		assert!(!out.contains("\\textbar"), "{out}");
		assert!(out.ends_with("}."), "{out}");
		let out = prose(&prose!(
			"{} splits {}.",
			attacker(),
			Prose::term("THRESHOLD_SPLIT[2](k)|1")
		));
		assert_eq!(
			out,
			"\\vpactor{Attacker} splits \\vpterm{\\vpprim{THRESHOLD}{SPLIT}\\vpcaps{2}(\\vpconst{k})\\vpprojection{1}}."
		);
	}

	#[test]
	fn prose_sets_a_named_primitive_as_one() {
		let out = prose(&prose!(
			"{} applies {} to {}, which {} confirms.",
			attacker(),
			Prose::primitive("AEAD_DEC"),
			Prose::term("e"),
			Prose::primitive("SIGNVERIF")
		));
		assert!(
			out.contains("applies \\vpterm{\\vpprim{AEAD}{DEC}} to"),
			"{out}"
		);
		assert!(
			out.contains("which \\vpterm{\\vpprimo{SIGNVERIF}} confirms"),
			"{out}"
		);
	}

	#[test]
	fn a_word_spelled_like_a_constant_is_a_term_only_where_the_narrator_named_one() {
		let out = prose(&prose!(
			"{} is handed {} by a leaks declaration in {}.",
			attacker(),
			Prose::term("a"),
			Prose::principal("Alice")
		));
		assert_eq!(
			out,
			"\\vpactor{Attacker} is handed \\vpterm{\\vpconst{a}} by a leaks declaration in \\vpactor{Alice}."
		);
		let out = prose(&prose!(
			"{} observes {} on the wire, where it is {}.",
			attacker(),
			Prose::term("wire"),
			Prose::term("HASH(it, wire)")
		));
		assert_eq!(
			out,
			"\\vpactor{Attacker} observes \\vpterm{\\vpconst{wire}} on the wire, where it is \\vpterm{\\vpprimo{HASH}(\\vpconst{it},\\vpsep \\vpconst{wire})}."
		);
	}

	#[test]
	fn a_possessive_after_a_principal_stays_prose() {
		let out = prose(&prose!(
			"{} is successfully used in {} within {}'s state.",
			Prose::term("s"),
			Prose::term("DEC(s, e)"),
			Prose::principal("Bob")
		));
		assert_eq!(
			out,
			"\\vpterm{\\vpconst{s}} is successfully used in \\vpterm{\\vpprimo{DEC}(\\vpconst{s},\\vpsep \\vpconst{e})} within \\vpactor{Bob}'s state."
		);
	}
}
