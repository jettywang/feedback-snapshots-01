Scale only (no width/height)
============================

.. image:: ../assets/chart-400x200.png
   :scale: 50%
   :alt: scale 50 percent without explicit dimensions

The production translator overrides read_size_with_PIL as a no-op so the
render path never probes images. Without a natural-size probe, scale has
nothing to multiply and the final img carries no dimension attributes;
the browser uses the intrinsic 400x200 size.
