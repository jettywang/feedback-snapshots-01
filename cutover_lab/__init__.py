"""Dual-broker cutover publisher for the RabbitMQ write-block exercise.

The package implements the handover pattern the acceptance scenario needs:

* two independent broker sides (the old end and the RabbitMQ target) each with
  publisher confirms;
* block-aware routing that overflows new-side traffic to the old side while the
  target reports ``Connection.Blocked`` and resumes the new side on
  ``Connection.Unblocked``;
* a bounded outstanding window per side so unconfirmed payloads cannot grow
  without limit;
* per-message attribution ledgers that record the side and confirm time of
  every real broker acknowledgement, including confirms that land after
  recovery;
* a self-contained lab scenario driver that injects a real resource block on
  the target, runs independent publisher processes, verifies zero losses and
  the memory bound, and prints the evidence the exercise asks for.

The modules only depend on the Python standard library and Pika.
"""

__version__ = '1.0.0'
