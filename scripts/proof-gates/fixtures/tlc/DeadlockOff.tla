---- MODULE DeadlockOff ----
\* Must FAIL: deadlocks at x = 2, and the .cfg hides it with CHECK_DEADLOCK FALSE (not pinned).
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x < 2 /\ x' = x + 1
Inv == x <= 2
====
