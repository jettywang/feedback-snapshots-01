"""Allow ``python -m experiments.r074_media_fallback`` to start the site."""

from .r074_site import main

if __name__ == '__main__':
    raise SystemExit(main())
