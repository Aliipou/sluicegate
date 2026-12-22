---- MODULE Unpinned ----
\* Must FAIL: this spec has no entry in the pin file.
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 5
Inv == x < 5
====
