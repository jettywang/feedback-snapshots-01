"""Cross-generation broadcast delivery alignment for Kombu + dual RabbitMQ.

This package is the reference solution and the executable acceptance drill for
task SS-261208-T10 ("broadcast routing across generations: aligning delivery
ownership for different subscription kinds").

Two RabbitMQ generations (old / new) receive the same numbered operations
events through dual write. Subscriptions come in two ownership models:

* independent subscriptions declare their own durable fanout queue and must
  each observe every event in their binding window exactly once;
* shared consumer groups run several replicas against one durable queue and
  the group as a whole must process every event exactly once.

The alignment layer combines (1) generation-fenced, drain-before-handoff
consumer ownership, (2) a persistent per-logical-subscription event ledger that
makes cross-broker mirror deliveries idempotent, and (3) explicit declaration
boundaries for subscriptions that join after cutover confirmation.

Entry points:

* ``python -m cutover_lab.drill --mode aligned``  - acceptance scenario (green)
* ``python -m cutover_lab.drill --mode legacy`` - naive reload reproduction
* ``python -m cutover_lab.manage cleanup``      - delete t10-* topology
"""

__version__ = "1.0.0"
