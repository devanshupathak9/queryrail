"""Allow ``python -m queryrail``."""

import sys

from queryrail.cli import main

if __name__ == "__main__":
    sys.exit(main())
