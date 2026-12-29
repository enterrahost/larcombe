# ADR 0001 — Compliance entry-point namespace

- Status: accepted
- Date: 2026-12-29
- Deciders: project architecture and compliance review

## Context

The compliance-module contract spec names the Python entry-point group `outreach.compliance`, while the gated implementation plan (G0.3, G4.2) names `larcombe.compliance`. The G0 scaffold declares `larcombe.compliance` in both first-party modules so the packages install with one stable group. Third-party module authors need one answer.

## Decision

The canonical entry-point group is **`larcombe.compliance`**. First-party module ids are `can-spam` and `popia`, each entry point loading a module object once modules land in G4. The project name is Larcombe; the plan's `larcombe.compliance` matches the package, documentation and console-script naming.

At G0 the declared entry points are placeholders (`get_module()` returns `None`). G4 replaces them with real module objects and must fail closed on a `None` or malformed result.

## Consequences

- The compliance-module contract spec must be updated from `outreach.compliance` to `larcombe.compliance` before G4 is implemented or published.
- The G0 acceptance test asserts the two first-party entry points exist and are loadable; it must not forbid additional entry points, because third-party modules are expected to declare the same group.
- Capability negotiation, versioning, sources and the rest of the contract vocabulary are unchanged and still frozen separately before G4.
