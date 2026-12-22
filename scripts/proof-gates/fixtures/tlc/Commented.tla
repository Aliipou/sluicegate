---- MODULE Commented ----
\* Must FAIL: the pinned invariant is commented out of the .cfg.
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 5
Inv == x < 5
====
