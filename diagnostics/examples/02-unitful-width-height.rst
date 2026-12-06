Explicit width/height with units (repo fixture style)
=======================================================

.. image:: ../assets/chart-400x200.png
   :width: 25.0%
   :height: 100px
   :align: right
   :alt: width 25.0 percent, height 100 px, align right

Docutils 0.23 turns the units into a scaled inline ``style`` first;
nh3 strips ``style`` because it is not on the img attribute allowlist,
and the readme_renderer emptytag override keeps the raw strings as
HTML width/height attributes.
