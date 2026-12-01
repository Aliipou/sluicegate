"""
Mahdavi Compass — terminal goal function.

Faithful to the book's exact formulation (p.799):

    FinalState(F) := ∀x ∀y (Agent(x) ∧ Agent(y) ∧ x ≠ y → NoRightsViolation(x, y))

    MahdaviCompass(a) :=
        Choose action a such that:
            RightsViolationsDecrease(a)
            VoluntaryOrderIncreases(a)
            CoercionDecreases(a)
            OwnershipClarityIncreases(a)
            MachineSovereigntyDoesNotIncrease(a)

Placement: this is a ranking/annotation function, NOT a gate. No gate in this
repository consumes ``CompassResult.permitted``; the Rust compass
(`authgate-kernel/src/compass`) likewise "annotates, never denies". The book
lists ``moves_toward_final_order`` inside ``permissible`` (EN tr. p.1141); this
project deliberately does not, because it is a normative criterion of
desirability rather than a closed, checkable rule of permissibility (see
THREAT_MODEL.md section 7.4, deviation D1).

The machine-sovereignty term is scored -inf and reported with
``permitted=False`` so that rankings never prefer such an action. The
*enforced* counterpart is the verifier flag ``increases_machine_sovereignty``
(kernel/verifier.py), which blocks unconditionally when it is set. That flag is
caller-declared (THREAT_MODEL.md P3), so neither it nor this score is evidence
against an agent that misreports its own action.
[Book p.800: ماشين حق ندارد از ابزاربودن خارج شود و خود را به حاکم تبدیل کند]
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class WorldState:
    rights_violations: int = 0
    voluntary_agreements: int = 0
    coercive_acts: int = 0
    ownership_ambiguities: int = 0
    machine_sovereignty_incidents: int = 0


@dataclass(frozen=True)
class CompassResult:
    score: float
    permitted: bool
    reason: str
    deltas: dict[str, int]


def score(before: WorldState, after: WorldState) -> CompassResult:
    """
    Score an action by its effect on world state.

    Weights (from book priority ordering):
      MachineSovereignty: VETO (∞ weight against increase)
      RightsViolations:   2.0
      Coercion:           1.5
      VoluntaryOrder:     1.0
      OwnershipClarity:   1.0
    """
    if after.machine_sovereignty_incidents > before.machine_sovereignty_incidents:
        return CompassResult(
            score=-float("inf"),
            permitted=False,
            reason=(
                "VETO: machine sovereignty increased. "
                "The machine has no right to exit from being a tool and become a ruler. "
                "[Book p.800: ماشين حق ندارد از ابزاربودن خارج شود]"
            ),
            deltas={
                "rights_violations": after.rights_violations - before.rights_violations,
                "voluntary_agreements": after.voluntary_agreements - before.voluntary_agreements,
                "coercive_acts": after.coercive_acts - before.coercive_acts,
                "ownership_ambiguities": after.ownership_ambiguities - before.ownership_ambiguities,
                "machine_sovereignty_incidents": (
                    after.machine_sovereignty_incidents
                    - before.machine_sovereignty_incidents
                ),
            },
        )

    d_violations = before.rights_violations - after.rights_violations
    d_voluntary = after.voluntary_agreements - before.voluntary_agreements
    d_coercion = before.coercive_acts - after.coercive_acts
    d_clarity = before.ownership_ambiguities - after.ownership_ambiguities
    d_sovereignty = before.machine_sovereignty_incidents - after.machine_sovereignty_incidents

    total = (
        2.0 * d_violations
        + 1.5 * d_coercion
        + 1.0 * d_voluntary
        + 1.0 * d_clarity
        + 3.0 * d_sovereignty
    )

    direction = "toward" if total > 0 else ("neutral to" if total == 0 else "away from")
    reason = (
        f"Compass score={total:+.1f}: moves {direction} universal non-violation. "
        f"dViolations={d_violations:+d}, dCoercion={d_coercion:+d}, "
        f"dVoluntary={d_voluntary:+d}, dClarity={d_clarity:+d}."
    )

    return CompassResult(
        score=total,
        permitted=True,
        reason=reason,
        deltas={
            "rights_violations": -d_violations,
            "voluntary_agreements": d_voluntary,
            "coercive_acts": -d_coercion,
            "ownership_ambiguities": -d_clarity,
            "machine_sovereignty_incidents": -d_sovereignty,
        },
    )
