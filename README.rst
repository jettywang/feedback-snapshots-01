Readme Renderer
================

.. image:: https://badge.fury.io/py/readme-renderer.svg
    :target: https://badge.fury.io/py/readme-renderer

.. image:: https://github.com/pypa/readme_renderer/actions/workflows/ci.yml/badge.svg
    :target: https://github.com/pypa/readme_renderer/actions/workflows/ci.yml

Readme Renderer is a library that will safely render arbitrary
``README`` files into HTML. It is designed to be used in Warehouse_ to
render the ``long_description`` for packages. It can handle Markdown,
reStructuredText (``.rst``), and plain text.

.. _Warehouse: https://github.com/pypa/warehouse


Check Description Locally
-------------------------

To locally check whether your long descriptions will render on PyPI, first
build your distributions, and then use the |twine check|_ command.

Structured Check Results
------------------------

The per-format ``render`` helpers return the final cleaned HTML as a string
(or ``None``).  Release-check integrations that need to distinguish *why* a
README cannot be delivered can use the optional structured entry point:

.. code-block:: python

    from readme_renderer import render_result

    result = render_result(readme_text, format="rst")
    if result.ok:
        publish(result.body)
    else:
        report(result.outcome, result.message)

A ``RenderResult`` reports the ``parse``, ``render``, ``clean`` and
``deliver`` stages, including the pre-clean HTML candidate
(``result.render.output``) and the exact cleaner return value
(``result.clean.output``).  The stable ``outcome`` category is one of
``ok``, ``empty_source``, ``unsupported_format``, ``parser_unavailable``,
``render_failed``, ``empty_render``, ``clean_failed`` or
``no_visible_content``.  Acceptance is decided from the final cleaned body
having visible text, so an explicitly empty draft, a renderer that produced
no candidate, a missing optional parser, a cleaner failure and content lost
during cleaning are distinct outcomes; a legitimate short description such
as ``Hi`` is still accepted.

The command line uses the same verdict for the same input:
``python -m readme_renderer README.rst`` writes the HTML to stdout and exits
``0`` for an accepted body, and prints a category diagnostic to stderr and
exits ``1`` for any non-deliverable result.  The string-returning
``render`` functions keep their original behaviour, so ordinary calls can
still take the HTML string directly.


Code of Conduct
---------------

Everyone interacting in the readme_renderer project's codebases, issue trackers,
chat rooms, and mailing lists is expected to follow the `PSF Code of Conduct`_.


Contributing
------------
Contributions are welcome. See `CONTRIBUTING.md`_ for setup and testing.


.. |twine check| replace:: ``twine check``
.. _twine check: https://packaging.python.org/guides/making-a-pypi-friendly-readme#validating-restructuredtext-markup
.. _PSF Code of Conduct: https://github.com/pypa/.github/blob/main/CODE_OF_CONDUCT.md
.. _CONTRIBUTING.md: https://github.com/pypa/readme_renderer/blob/main/.github/CONTRIBUTING.md

Copyright © 2014, The Python Packaging Authority.
