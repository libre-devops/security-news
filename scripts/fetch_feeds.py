#!/usr/bin/env python3
"""Rebuilds the site's data files. The code is in newsfeed/, and its main() has the options."""

import faulthandler

from newsfeed.pipeline import main

if __name__ == "__main__":
    # The job is stopped at 15 minutes with nothing in its log. This says which source was stuck.
    faulthandler.dump_traceback_later(600, exit=True)
    raise SystemExit(main())
