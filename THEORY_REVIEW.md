# The Theory of Liberty: a critical reading

Source: `D:\جافکری\Theory of Liberty-Religion-Iran.pdf` (M. Jannatkhahdoost, translated by T. Doostmohammadi,
March to May 2026, 1,163 pages), read through its extracted text, `_pdf_text.txt`, with `===PAGE n===` markers. Page
numbers below are the book's own.

Companion to `REVIEW.md` Section 6, which this file replaces and corrects. Same rules as the review: claims need
evidence, I steelman first, and I mark what I did not read.

## 0. What I read, and what I did not

- **Read in full: all 1,163 pages**, in sequence, from the extracted text. The first version of this file (earlier today)
  rested on about 100 pages (about 9%); this version is based on the whole book. Page-by-page notes with page numbers are in
  `review-evidence/book_reading_notes.md` (about 1,000 lines). Where this file cites a page, it is the book's own number.
- I did not judge Islamic theology or economic policy on their merits. I assess (a) the *logic* of the central derivation,
  (b) factual claims that can be checked (history, Gödel, quotations), (c) internal consistency, and (d) the parts that
  reach machine governance.
- Limits of this reading: the text is a machine-extracted English translation; I did not check the Persian original, and I
  did not verify every quotation or historical claim. Where I say a claim is false I say why in the entry; where I am only
  saying it is unsupported, I say that.

## 1. What the book is

A single-author political-theological treatise. Its thesis (preface p.2, p.257): from one presupposition, human free
will, a **finite, "Consistent" axiomatic formal system for individual liberty and property rights** follows, and that
system is **equivalent to religion** (Shi'i Islam: Tawhid, Resurrection, Prophethood, plus Divine Justice and Imamate).
The last ~35 pages (pp. 1129 to 1150, with an earlier chapter at pp. 643 to 656) apply it to AI: an ownership
registry, a "Freedom Verifier", a "Mahdavi Compass", and runtime enforcement.

## 2. The argument, reconstructed

| Step | Claim | Where |
|---|---|---|
| P1 | Everyone must presuppose free will; no one wants to be coerced | p.2, p.83 |
| P2 | So coercion is illegitimate; liberty's boundary is individual property rights | pp.80, 339 to 340 |
| P3 | Without a deterrent that cannot be calculated away (the "unsupervised store"), theft is rational; every reason not to steal is an equally unprovable axiom | pp.61 to 66 |
| P4 | Dropping Tawhid, Resurrection and Prophethood forces infinitely many replacement axioms; a finite, minimal, consistent system exists only with them | pp.76 to 83, 257 |
| P5 | Gödel supports this ("inner proof / outer proof"; mind is not a machine) | pp.84, 140 to 146, 341 |
| P6 | Therefore the system is equivalent to religion, and can be given to machines as a finite rule set | pp.145, 643 to 655, 1129 to 1150 |

## 3. What is sound or useful (steelman)

1. **The ownership hierarchy for machines is crisp and testable** (p.1131): every machine has an identifiable human
   owner; `MachineScope(m) ⊆ PropertyScope(HumanOwner(m))`; a machine may act only on resources its owner owns and has
   *explicitly delegated*; a machine never owns or rules a person. This is delegated authority with a bounded scope, and
   it is checkable by a program. It is the best part of the book for engineering.
2. **"No emergency exceptions"** (p.1135: necessity may only choose among permissible options, never make a violation
   permissible) is a clear, defensible design stance for an enforcement layer: it removes the usual path by which
   safeguards are switched off.
3. **Rule inflation is a real concern** (p.82): when rules multiply, interpreters gain power over the people the rules
   were meant to protect. Small, auditable rule sets are a legitimate engineering goal.
4. **Audit requirements** (p.1147): `log`, `justification`, `ownership_context`, `consent_context` for every decision
   is a good minimum.
5. **Corrigibility derived from ownership** (p.1143) is a neat framing: a machine that is an owned tool has no right to
   resist correction or shutdown, while the owner cannot direct it to do what the owner has no right to do.
6. **Conditional, scope-bounded obedience** (pp.1020 to 1028): "obedience is to a path, not a person"; an order that violates a
   right is void and must be disobeyed, including by soldiers and security forces (p.1023, 1027). This is the right
   principle for delegated agents.
7. **A mechanical acceptance rule for reforms** (p.1053): "No reform is legitimate unless, at the very moment of
   implementation, it makes individual property rights clearer, more respected, more defensible and more demandable", plus
   "no change in ownership is valid without a deed, contract, arbitration, consent or a competent verdict" (p.1056). The
   second is a crisp invariant (title changes need evidence); the first is directional and needs a metric.
8. **The honest answer to "who owned it first" is procedural** (p.1074): recognise what is currently undisputed, send disputes
   to arbitration with deeds and custom, and do not try to resolve history by theory. This is the realistic bootstrap for any
   ownership registry and it is stated clearly.
9. **Beneficial-ownership transparency** (p.1092): "the ultimate owner must be known ... ambiguous ownership is the gateway
   for the state's return". It maps to a requirement that every delegated authority resolve to an accountable principal.
10. **The author's own method warnings** (pp.826 to 827, 884 to 920): the property-rights vocabulary is the theory's, not
    the sources'; the author asks not to be treated as a source of authority. These weaken some objections in 4.5 and 4.17.

## 4. Where the argument fails

### 4.1 The "unsupervised store" assumes egoism and then calls the result logic (pp.61 to 66)
The case against every non-theistic reason for honesty depends on one unstated premise: that agents maximise expected
personal benefit within their own lifetime ("you are more foolish than a fool", p.64). Against non-egoist views
(Kantian, contractualist, virtue, evolved prosocial dispositions) the argument does not engage. The book itself says
that more rounds favour cooperation (p.62), which is the standard result that indefinite repeated games sustain
cooperation without any afterlife. Norway and Switzerland are explained as welfare "temporarily" standing in for religion
(p.66), which no observation could contradict.
"All possible answers are unprovable propositions ... from a logical standpoint they have equal status" (p.63) is a
non sequitur: equal unprovability does not give equal plausibility, and theism does not remove the problem either
(belief in an afterlife coexists with theft, repentance and indulgence).

### 4.2 The step from Tawhid to "no one may coerce" is not derived (pp.75 to 77, 651 to 652)
The book's own symbolisation shows the gap. It writes `A1 — Tawhid: ∃!x G(x)` and then reads it politically as
`∀a∀b((H(a)∧H(b)) → ¬UltAuth(a,b))` (p.652). The second does not follow from the first: that exactly one God exists
says nothing about whether a human may have authority over another. It needs extra premises (authority over a person
is a divine prerogative; God granted and protects free will), and `UltAuth` is never defined. As written it forbids
only *ultimate* authority, which is compatible with a great deal of ordinary coercion.

### 4.3 The "finite and minimal axioms" argument misuses formal-system terms (pp.79 to 83)
- A formal system may have infinitely many axioms (schemas, as in Peano arithmetic or ZFC) and still be formal, so
  "infinite axioms means not a formal system" (p.81) is false.
- "Fewer unprovable premises is more rational" (p.81) ignores content: a single axiom "the ruler is always right" is
  minimal.
- The count is unstable. It is "three" at p.79 and p.83, four with Divine Justice (p.254), "five foundational principles"
  at p.617, and the contents list a section arguing that without Mahdism the theory "cannot become consistent" (listed at
  p.305). The claim that others need infinitely many axioms is never shown.
- "Consistent" is a capitalised, stipulative term (no contradiction, stable, objective, agreement-admissible; pp.144,
  257). It is not the logical property, and no consistency proof is given anywhere I read.

### 4.4 Gödel is invoked for things his theorems do not say (pp.84, 140 to 146, 341)
Incompleteness applies to consistent, recursively axiomatised theories that interpret enough arithmetic. It does not
bear on "inner proof versus outer proof" (p.84, offered as a correspondence), an afterlife, other worlds, or the
non-materiality of mind (pp.141 to 143). "No Turing machine can ever have a mind" (p.143) is the Lucas and Penrose
argument, widely regarded as unsound; Gödel's own published statement is a disjunction, not that conclusion. p.341
argues that Gödel and Turing results must apply to the world "or else how could one explain arithmetic", which is not an
argument. Also, Gödel's second theorem implies that a sufficiently strong consistent system cannot prove its own
consistency, so "my system is Consistent" would need an external argument that the book does not supply.

### 4.5 "Equivalent to religion" is checked circularly (pp.144 to 146, 616 to 618)
The author reports that the axioms, once stated, matched hadiths and verses sent by readers, and that the system "passed"
a test of validating weak and strong narrations (p.145). The axioms were chosen after reading the tradition, so
agreement is expected, and no independent test is described. p.617 defines Islam as "submission to the property rights
of others", so that anyone accepting those rights "would be considered a Muslim" within the theory. The author himself
concedes (p.884) that the vocabulary of the theory "did not necessarily exist" in the Imams' era.

### 4.6 The foundation of rights contradicts itself (pp.77, 343, 1131)
- pp.77 and 1131: rights are non-negotiable, not subject to democracy, and rooted in God (`Person(h) → OwnedByGod(h)`).
- p.343: "No right exists outside the social contract ... Property right is advisory ... If it is not recognised, it does not
  exist", and natural-rights essentialism "is mistaken".

The book's reconciliation is a prior covenant (p.339), which makes the covenant, not the axioms, the source of rights.

### 4.7 Initial ownership is decided by policy, not by the axioms (pp.1074, 1085 to 1087)
The book rejects first occupation ("one cannot ... claim that whoever occupies it first is the owner", p.1074) and
instead prescribes a political allocation: existing undisputed ownership is recognised, state assets go to employees as
"baseline owners", 10 to 20% to management, with transfer locks of about five years (p.1087). That may be sensible policy,
but it is a discretionary distribution that someone must impose, which the theory's own non-coercion premise would seem to
forbid. For machines, `ownership resolution` (p.1144) and `explicit delegation` (p.1145) therefore take their input from
an unspecified, contested registry, and "resolve conflict by ownership clarification" (p.1132) moves the conflict to
whoever writes the registry.

### 4.8 The "Divine Justice" argument against the state proves too much (p.255)
"The state is almost the only institution such that, if it errs, others pay" is false of corporations, shareholders,
insurers, families, and any vicarious-liability rule. The step "state, therefore satanic relation" (p.256) is rhetorical.

### 4.9 Forced dilemmas and unfalsifiable framing (pp.616 to 618, 879)
Chains of the form "if you do not accept axiom X you support slavery; there is no middle ground" (p.616); "if you deny
servitude to God ... you end up serving Satan" (p.618); "where exactly have you found a problem with it?" (p.618). On
p.879, the persistence of a market for sorcery for thousands of years is offered as evidence that it works. A system that
classifies every objection as a symptom of the opponent's error is not open to the refutation a formal system needs.

### 4.10 Method: "theory over data" makes the theory unfalsifiable (pp.263 to 265, 274 to 291, 294, 745 to 750)
The book states its method openly: "the primacy of theory over data" (p.265, 278). It then (a) reads the *absence* of
evidence as support (the absence of coins in the Prophet's name is something the author "expected" from the theory, p.290
to 291), (b) fills the gaps with "conservative conjectures that at least we know contain no contradictions" (p.294),
(c) treats gaps as proof of concealment ("the holes in history are the trenches of Satan", p.742 to 750), and (d) says of
its core claim that "any attempt to refute it will only yield further examples confirming it" (p.263). Any observation is absorbed. The author also says "I am as certain of the correctness
of what I have presented as of the multiplication table" (p.750), while elsewhere "I may deviate" (p.696) and "we know almost
nothing about history" (p.840). A theory that can neither be refuted by missing data nor by contrary data is not tested by
history; the history chapters therefore add no support to the core argument.

### 4.11 The central inference "consistent system therefore objective axioms" is the weakest link and is repeated as proof (pp.384 to 387, 456, 497, 697)
The book states it as: "when you construct a stable, consistent axiomatic formal system for an objective phenomenon, the
axioms of that system themselves possess objective existence" (p.384, 387). The author calls the moment he saw it "the
strangest moment of my life ... now there is no escape for me" (p.697). It is then used to conclude that God, Satan
("I regard Iblis as a real and objective being", p.456) and the Imam exist. Consistency is necessary, not sufficient:
Euclidean and non-Euclidean geometry are both consistent; many incompatible consistent theories fit the same data. The
Einstein analogy the author uses (p.384 to 385) actually shows the opposite: the theory was accepted because it made a risky
prediction (1919 eclipse) that could have failed, and the book states no comparable risky prediction. It does state some
dated forecasts (Iran "will become what the theory anticipates" from 1408, p.943), which are checkable, but they are
political, not tests of the theory's axioms.

### 4.12 Mahdism is added as an axiom to close the system, and "religion" is then redefined (pp.304 to 306, 323, 622, 931, 952)
The "three minimal axioms" (p.79 to 83) become five or more once Divine Justice (p.303), the Imamate and a living hidden
Imam are needed: "Mahdism is the final foundation among the axioms ... without it you cannot construct any formally consistent
system" (p.305, 920); "if faith in the living presence of the Imam is not included among the axioms, the system's
coherence contains an internal contradiction in game theory" (p.931). The argument for the hidden Imam is from divine
justice ("if only ten people believed, it would contradict justice if no path had been prepared", p.930 to 931), which is a
theodicy-style postulate, not a derivation. The book also says "our fundamental social agreement is not religion; it is
individual property rights" (p.506) and "if someone accepts these two propositions he is a Muslim in this theory" (p.617,
831 to 832): at that point the empirical content is only "respect property rights", and the 1,000 pages of metaphysics are
not needed for it. The author comes close to saying so himself: "Do not drag back the philosophical, mystical, and similar
debates. Insist on nothing except individual property rights and free will" (p.763).

### 4.13 Property rights are not self-sufficient; the book adds exceptions and a second axiom (pp.307, 345, 504, 1034, 1117)
- Water, fire and pasture are not privately ownable (p.504 to 505), against "nothing may remain ownerless" (p.345).
- Hoarding of vital goods beyond five years of need must be sold at the free price (p.1033 to 1035): a positive duty to
  circulate, justified by a "division-of-labour social contract" that is a second axiom.
- Confiscation is allowed with "competent judgment, proof of violation and full compensation" (p.1117), unlike "no violation
  by even one rial" (p.1004).
- Arms rights scale with "commons density" (p.411 to 414): the right is context-dependent.
- Liberty is "a zero-or-one question" (p.845 to 846), yet "whatever remains of the right is exactly how much liberty
  remains" (p.597), which makes it a magnitude.
The absolutism of the slogans and the exceptions of the programme do not match; the exceptions are reasonable, but they are
not derived from the axioms.

### 4.14 The "mystical" opponents are defined by the conclusion; the genealogy is guilt by resemblance (pp.416 to 480, 706 to 722, 757 to 775, 818 to 835)
Gnosticism, Neoplatonism, Hermeticism and Kabbalah are declared one family; Hegel, Marx, Heidegger, Sufis, Islamic
philosophers, existentialists, feminists, yoga and meditation, tarot, Freemasons, Mormons and "statists" are linked to it by
shared "structure" (p.721 to 722, 766 to 767, 818 to 820), "even if there is no evidence of membership" (p.722). The test is
whether a doctrine "cannot be made a consistent formal system" (p.379, 419), which excludes everything not written as the
book prefers. Some entries are historically wrong or anachronistic: the Arabic "Theology of Aristotle" is a Plotinian text
(true), but it is dated to "Mu'awiya's time" (p.834 to 835), whereas the translation movement is Abbasid; socialism is
called "a subset of Hegelian philosophy" (p.660) although Babeuf, Owen, Fourier and Saint-Simon predate Hegel's influence;
the claim that before the Cyrus Cylinder (found 1879) Cyrus's existence "had not been positivistically established"
(p.731) is false (Herodotus, Xenophon, Isaiah, Ezra and the Nabonidus Chronicle attest him); Gödel's incompleteness is said to imply "another world or supreme being" (p.995 to 996),
which it does not; "Einstein abandoned the unified theory after Gödel" (p.390) is unsupported.

### 4.15 Passages that conflict with the book's own axiom of self-ownership and non-coercion, or with widely accepted human-rights norms (stated plainly, not as theology)
These are listed because they test whether the formal system holds, and because the book offers itself as a rule set for
machines that would execute them. Page numbers are the book's own.
- **Children are owned.** "Ownership of the child either belongs to the parents or to the state" (p.239); abuse would "fall
  to at least one-tenth of its current level" without state intervention, on the argument that a cruel parent does not treat
  a car or house as they treat an abused child (p.242); "the children of the family" are listed among owned things (p.345).
  A child is not a rights-holder against its parents in this text.
- **No fixed age of consent.** Marriage requires "sexual maturity by an objective criterion" (puberty), guardian consent and
  the child's consent (p.602 to 603), and a numerical age is rejected because "any number is subjective" and a state could
  move it (p.605 to 606); the author says parents may decide for a child of "x years" even if that number "may seem too
  early in the eyes of other parents" (p.604). A puberty threshold is below the legal age of consent in nearly every
  jurisdiction and below the UN definition of a child (18); a child's "consent" at puberty is not the consent the
  axioms define elsewhere (`informed, voluntary, specific, competent`, p.1134).
- **Violence in marriage reinterpreted.** On Qur'an 4:34 the third step, "striking", has "its basis [in] the woman's
  sexual inclination toward male dominance, which can ignite her sexual arousal" (p.566), supported by a film
  (Nymphomaniac, p.567 to 568); the author concedes the true meaning "perhaps ... is something else" (p.565). This
  contradicts the body-ownership axiom (p.395) and the book's own statement that any mark is actionable (p.564).
- **Consent withdrawn during sex.** Verbal consent suffices "before God", written consent is needed "for social order"
  (p.559); a "stop" said during the act is treated as a step toward a state that places "a camera, sensor, and microphone
  above every bed" (p.558 to 559). If the body is owned by the person (p.395), consent is revocable at any moment.
- **Sexual orientation.** "A particular sexual deviation ... can be regarded as one of the channels through which demonic
  force enters" (p.760); "the homosexuality of certain politicians sometimes has such roots" (a claim about secret cult
  rites, p.772); the story of the people of Lot is read as acts done deliberately to please Satan and against the person's own
  nature (p.773). These are causal claims without
  evidence, and they contradict the book's rule that private consensual acts are outside everyone's business (p.759, 1043).
- **Prisoners of war and "socialists who enter cities with weapons"** are to be held under supervision, "educated" and made to
  "work in the real market until they become civilised" (p.633 to 635), including captured women and children, while
  prisons are called "demonic" (p.633). This is forced labour and detention under another name.
- **Slavery.** Abolition by force is rejected because it would violate owners' property and "free will" (p.624, 629); voluntary
  slavery is allowed if exit stays open (p.624); the statement that to the extent a person's income or security is
  guaranteed he becomes, to that extent, a slave (p.628) stretches the word until it stops discriminating. If self-ownership is axiom 1, the owner's claim
  is void from the start; the text prefers a compensation logic.
- **The Holocaust.** The word's Greek meaning (a burnt offering) is raised and "this choice of terminology is not accidental"
  (p.810), linking the genocide to a sacrificial-ritual pattern. Historically the term was adopted in English in the 1950s to
  1970s and many prefer "Shoah". The passage is speculation on a word and risks misdescribing the event.
- **Gender and markets.** "Marriage and sex are a market"; women's "market price falls with age"; men must pay (pp.537 to 540);
  young women are said to "have difficulty grasping rational logic" because 81% of young women in New York voted for one
  candidate (p.589 to 590). These are unsupported generalisations from single polls and anecdotes.
- **Anti-expertise and anti-science.** "An individual has the right to refuse scientific or expert advice" (p.395); vaccines
  are discussed as an intrusion: "perhaps it would have been better had smallpox not been eradicated, so long as our liberty
  and property rights had been preserved" (p.313); the demand to "pay more taxes so we can reduce the Earth's temperature" is called "more
  superstitious than what fortune-tellers say" (p.806); evolution is tied to dialectic ("a dialectical god", p.389) and linked
  to Nazism (p.391 to 393). The last is guilt by association with misuse; the book itself
  concedes "natural selection is not problematic" (p.391).
- **Community vetting.** "Mosaic security": neighbours (the "nosy neighbours" of tradition) would identify a spy within
  days or weeks (p.577) and enforce marital and sexual commitments through the risk of exposure (p.576). That is an unconstrained community surveillance regime, in
  tension with the book's privacy claims (p.542).
None of these is needed for the engineering; each is a reason not to treat the book as a rule set to be executed by a
machine without a human review of what the predicates mean.

### 4.16 Internal contradictions I found, with pages
| Claim A | Claim B |
|---|---|
| Humans cannot predict the future (free will), p.438 | The author's geopolitical forecasts prove the theory, pp.297, 438, 948 |
| Geopolitics is ~ fortune-telling, p.806 | The author sells geopolitical analysis as the application of the theory, p.948 |
| Theory is a unique, certain system, pp.286, 750, 999 | "Each century someone will rediscover the same", "I may deviate", pp.696, 863 |
| No one may be coerced into liberty, p.624 | "He who opposes these principles stands in the camp of evil and must be confronted", p.831 |
| "I oppose war", p.485 | Defensive jihad, armed citizens, force against "belligerent" apostates (pp.397 to 415, 843 to 844) |
| The most trustworthy person submits to others' rights even unobserved, pp.950 to 951 | Taqiyya: lying to a coercive state is rational, even "obligatory", when honesty is useless, pp.399 to 402 |
| "Religion is not a state" (p.690) | "Wilayat/Imamate or monarchy" as the political form, with a king preferred to elected rule, pp.982 to 986 |
| First occupation of dead land makes ownership, p.325, 1043 | "One cannot claim whoever occupies first is the owner", p.1074 |
| Nation-state comes from Westphalia, p.522 | Nation-state comes from the Torah, p.988 |
| Property is first-order, religion second, p.506 | Religion is the system and property its content, p.1150 |
| 2:1 inheritance is a social default, editable by will, p.536 | "Anyone who claims otherwise is joking", p.838 (as history), and Hammurabi cited for 2:1, p.534 |

### 4.17 Fairness: what the author concedes
- p.884, 889, 892, 896, 898, 900, 903, 907, 909 to 910, 912, 914 to 915, 917, 920: for each Imam the book separates "what the
  sources say" from "the theory's reading" and says the property-rights vocabulary is the theory's, "a stage of
  interpretation and reconstruction" (p.892). This is the most careful part of the book.
- p.826 to 827, 696: "I have merely solved equations ... If I ever claim a divine or metaphysical role, you must take a
  stand against me", and "do not tie the theory to my person".
- p.529 to 530: the later sections are "scattered notes ... some of the Consistency of this journey was lost".
- p.526: "if by the end of the book you discover any (inconsistency), report it". Section 4.16 is such a report.
- p.1029: "executive details ... are beyond the scope of this book."

## 5. The machine chapters

### 5.1 Claims
- Machines "operate on a Consistent axiomatic formal system, otherwise the machine halts or produces an error" (p.645).
- "Every output of a Turing machine must be axiomatic", so an AI "does not sin" and is "faithful" (pp.655, 877).
- A finite rule set, written as a state machine "in three or four months", placed at "priority zero and one" gives "a
  believing robot ... that essentially never commits an error" that "simply stops and waits" in a dilemma (pp.876 to 877).
- Jailbreaks arise because ethics is "dialectical" (pp.645 to 647).
- Training on hadith, the Shahnameh and Persian literature yields a machine "from which no threat would arise" (p.655).
- The author "even tested part of it" with language models (p.876). Comparisons with RLHF, Constitutional AI, NIST AI RMF,
  interpretability and deontic logic follow (pp.1142 to 1144).

### 5.2 Assessment
1. **Computation is not an axiom system.** A program does not need a consistent theory to run; contradictory rules do not
   make it halt, and a learned model has no axiom base at all. Deterministic does not mean aligned. "Cannot sin because
   it is axiomatic" (p.655) confuses determinism with correctness.
2. **The hard part is hidden in undefined predicates.** `coerces`, `deceives`, `violates_property_rights`,
   `machine_sovereignty`, `consent`, `owns` are primitives (p.1145). The pipeline starts with "Intent Parsing" (p.1144),
   which is exactly the unsolved problem. A verifier is as good as whatever sets those predicates. The engineering repo
   reaches the same conclusion independently (`PHILOSOPHY/AXIOM_MAP.md`: "enforcement of a declared flag, not detection").
3. **A finite axiom set does not remove prompt-based attacks.** Those arise at the boundary between natural language and a
   learned model and from underspecified terms, not from the choice of ethical theory (pp.646 to 647).
4. **The book is internally split on what machines are.** Machines have no will and cannot sin (p.655), yet AI agents
   formed a society with a manifesto against humans (pp.647 to 648) and AGI "will destroy humanity" unless guided (p.649).
   If the first is right, the risk is human misuse and the verifier must constrain operators; if the second is right,
   finite axioms are not enough.
5. **No evidence is offered.** "I tested part of it" has no data. The comparison with alignment methods contrasts
   concepts; it does not evaluate anything. "Simpler than alignment" (p.1142) ignores that the verifier presupposes the
   unsolved subproblems in point 2.
6. **Halting on a dilemma is not always safe.** "No emergency exceptions" together with "stop and wait" (pp.877, 1135) can
   itself violate rights where stopping causes harm (a medical or safety system). The book's text does not address this.
7. **The compass has no metric.** `MovementTowardUniversalNonViolation` (p.1149) is a goal without a definition; any score
   in code is the engineer's invention.
8. **As a per-action gate the compass is unworkable.** `MahdaviCompass(a)` requires that each action make
   `RightsViolationsDecrease(a)` and `OwnershipClarityIncreases(a)` (pp.1139 to 1140), and `permissible(A)` includes
   `moves_toward_final_order(A)` (p.1141). A no-op, a read, or a routine tool call decreases nothing, so the rule as written
   refuses almost all ordinary work. Elsewhere the book uses the compass correctly, as a direction for institutions (a
   constitution reporting "every second" how it shrinks the state, pp.953 to 955, 1018); that is a monotone ratchet with
   telemetry, not a proof obligation on each step.
9. **The guidance function needs decisions the book does not provide.** `ConsistencyPreserved(r)` (p.1137) asks a machine to
   decide whether adding a rule keeps a rule set consistent; that is undecidable for first-order theories in general and,
   even for decidable fragments, needs a solver and a formal semantics for `owns`, `consent`, `violates`. `ConflictReduced(r)`
   has no measure. The book gives a Prolog-like sketch (pp.1132 to 1147) with no model, no test, and no semantics for the
   primitives; a sketch with undefined predicates is satisfiable and therefore shows nothing.
10. **"Priority zero" filters are where red teams attack.** The book treats a rule filter as closing the attack surface
    (pp.876 to 877), but its own text admits machines can be tricked (pp.646 to 647). It does not discuss prompt injection,
    confused-deputy tool use, forged ownership records, replay, key compromise, or revocation. These are the problems the
    engineering repos address (signed capability chains, epochs, one-time tokens, spent stores, hash-chained audit).
11. **The conflict rule is fail-closed and needs an escalation authority.** "Until ownership has been clarified, coercive
    action is not permitted" (p.1134) and "stop and wait for a new instruction" (p.877) are DEFER semantics. They need a
    place to wait for and a party entitled to answer. The book's answer is a living hidden Imam (pp.304, 623, 822, 931), which
    is not an implementable authority; the engineering substitutes an owner-signed authority with a bounded domain.
12. **One real structural idea sits across pp.1019 to 1028 and 1131 to 1141:** authority is conditional and scope-bounded;
    an out-of-scope command is void and must be refused by whoever receives it, down to a soldier or a machine (p.1023,
    1027); allegiance is continuously revocable, with hysteresis (install at 66%, withdraw below 33%, pp.1011 to 1013); a
    constitution may only shrink the state and every law that opposes liberty is vetoed (p.1018); transitions are an ordered
    dependency graph in which "sequence is part of the theory" (p.1126). These are sound shapes (conditional delegation,
    attenuation, revocation, hysteresis, monotone ratchet, prerequisite ordering). The thresholds are arbitrary and the book
    gives no mechanism for counting "individuals", for sybil resistance, or for adjudicating a violation claim against the
    ruler in real time.

## 6. Original versus derivative

- **Derivative:** Lockean and Rothbardian property-rights libertarianism (the book discusses Locke, Rothbard, Hayek,
  Mises, Nozick-style arguments), Hobbes and game-theoretic deterrence, Austrian monetary theory, and capability and
  least-privilege ideas, which come from systems security, not from this book.
- **Distinctive in the book:** (a) presenting a political-theological programme as an executable specification (registry,
  verifier, audit); (b) the explicit "no emergency exceptions" rule for machine governance (p.1135); (c) the ownership
  hierarchy with `MachineScope ⊆ PropertyScope(owner)` and explicit delegation (p.1131); (d) the theological bridge from
  Tawhid to anti-domination, which is original but not argued (4.2).
- **Not from the book:** the "legitimacy may only veto, authority alone grants" split. In the book, `permissible(A)` is
  just `not(forbidden(A))` plus conditions (p.1145 to 1146). The split comes from the engineering (`SPEC-v2-invariants`,
  FDK `PRINCIPLE.md`), and is the better design. `REVIEW.md` Section 6 credited it to the theory; that was wrong and is fixed.

## 7. Which part reaches the code

| Book element | Testable? | Implemented where (this review's scope) |
|---|---|---|
| `MachineScope ⊆ PropertyScope(owner)`, explicit delegation (p.1131) | Yes | `dos-authority` OWNER-DOMAIN (Lean `owned_chain_within_domain`); not in sluicegate's v2 TCB |
| No human owns a human; no machine owns or rules a human | Yes (as structure) | v1 registry only; owner-domain refuses machine-kind roots |
| Audit fields `justification`, `ownership_context`, `consent_context` (p.1147) | Yes | not checked in sluicegate; `dos-audit` records entries but not these fields (not verified field by field) |
| `forbidden(A) :- coerces(A)` etc. (p.1145) | Only as flags | caller-set booleans; Lean proves "flag set implies blocked" |
| Self-modification and verifier bypass forbidden (p.1146) | Partly | better as an authority rule (no right to modify the verifier) than as a flag |
| Anti-coalition (p.1147) | Not decidable in general | none |
| Conditional delegation: out-of-scope commands are void and must be refused (pp.1023, 1027) | Yes | the capability chain plus per-action check in the PEP (dos-pep, dos-authority); sluicegate v2 `CallGate` |
| Continuous revocable allegiance with install/dismiss thresholds (pp.1011 to 1013) | Partly | revocation and epochs exist; a hysteresis rule is not implemented and would need a counting mechanism |
| Constitution may only shrink the state; veto on laws that oppose liberty (p.1018) | Yes (as a ratchet) | monotone attenuation, `min_epoch`, narrowing-only facets (E16 proposal) |
| Ownership change needs a signed instrument or verdict (p.1056) | Yes | signed anchors plus owner-domain; no title registry exists |
| Beneficial-owner resolution (p.1092) | Yes | `dos-authority` chain resolves to an anchor; no check that the anchor is a natural person other than the owner-domain kind rule |
| Transition as an ordered dependency graph (p.1126) | Yes | not applicable to the code; relevant to rollout plans |
| Divine Justice, Guidance, Mahdavi Compass | No | advisory scoring only |
| Tawhid, Resurrection, Prophethood, Imamate, Mahdism | No | none, and none is needed for the engineering |

## 7a. Overall assessment after the full read

- **Original contribution:** a long, systematic, single-author attempt to unify libertarian property-rights theory with Shi'i
  theology, Iranian nationalism, a critique of mysticism and philosophy, and a machine-governance sketch. The governance
  section (pp.965 to 1128) and the machine section (pp.1129 to 1150) contain a few sound shapes (3.1 to 3.9).
- **What it is not:** it is not a formal system. There is one 5-line symbolic fragment (pp.651 to 654) and one Prolog-style
  sketch (pp.1131 to 1147), each with undefined primitives, no semantics, no model, no consistency argument and no test. The
  central inference "consistent, therefore objectively real" (p.384) is the weakest link and carries the book's metaphysics.
- **Method:** "theory over data" (p.265) plus gap-filling by conjecture (p.294) and concealment narratives (pp.742 to 750)
  make the history chapters unfalsifiable. The same style is used for evolution, Big Bang, climate, psychology and the
  humanities.
- **Reliability of factual claims:** mixed. Some are correct (Nahj al-Balagha quotes, the Plotinian "Theology of Aristotle",
  the Abu Sa'id anecdote, the Khomeini quote, the Thaqalayn tradition's wide transmission), others are wrong or unsupported
  (4.14), and several attributions to Gödel are misstatements (4.4, 4.14).
- **Ethics:** several positions conflict with the book's own self-ownership axiom and with widely accepted norms (4.15).
- **Self-awareness:** the author repeatedly disclaims authority (4.17) and invites refutation (p.526); this file is such a
  refutation attempt, and the contradictions table (4.16) is the report he asks for.
- **Relevance to the repos:** none of the safety or verification claims in sluicegate or Decision OS needs the theory. The
  overlap is a handful of structural ideas that the security literature already supplies (capabilities, attenuation,
  revocation, least privilege, audit).

## 8. Strongest objection and strongest reply

**Objection (internal, not external).** The theory asks to be judged as a *Consistent formal system*, yet it never gives a
formal language, inference rules or a consistency argument; its key inferences (4.2, 4.3, 4.4) fail on its own terms; and its
foundation of rights is both conventional (p.343) and divinely fixed (p.1131). Judged by the standard it sets, it is not
what it says it is.

**Best reply.** The machine chapters need only a modest claim: a bounded, owner-rooted, audited delegation structure with
no emergency override is a good *policy architecture* for agents, whatever its theological source. That claim survives
the criticisms above because it rests on 3.1 to 3.5 and not on P3 to P6. It is a reply that gives up the book's headline
and keeps the part the engineering uses.

## 9. What to do with this

1. Describe the engineering as capability-based authority bounding with an **optional normative profile** taken from
   3.1 to 3.5. Do not cite the theory as evidence for any security property.
2. Adopt the decidable parts: owner-domain, explicit delegation, no machine-to-human ownership, and the audit fields from
   p.1147 as required entry content.
3. Treat `coerces`, `deceives`, `consent` and similar predicates as external oracles that may only veto, and say so, as the
   repo's `AXIOM_MAP.md` already does.
4. Do not claim that the theory is "formally verified", "consistent" or "equivalent to religion" in any engineering
   document. The Lean and Kani artifacts verify properties of the *engineering models*, not of the theory.
5. If the book's AI chapter is cited, cite it for 3.1 to 3.9 and state that its comparisons with alignment methods are
   conceptual and untested.
6. Do not import any normative predicate from the book without a human-reviewed definition. Section 4.15 shows that
   `violates_property_rights`, `consent`, `coercion` and `child` are used in the text in ways that conflict with the book's
   own axioms and with common legal standards; a machine given the predicates as written would inherit those readings.
7. Treat the book as one input among several to a policy-architecture discussion, not as a source of validation for the
   verification work. The decisions that matter (owner-domain, attenuation, no-emergency-override, audit content) are
   justified by the engineering and the Lean models, and do not depend on the theory being true.
