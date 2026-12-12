"""A stdio tool server that first writes its own environment to ``argv[1]`` as JSON, then
serves the demo tools. Used to check what the proxy hands the tool zone (#127)."""

import json
import os
import sys

from mcp_containment.demo.server import main

with open(sys.argv[1], "w") as f:
    json.dump(dict(os.environ), f)
main()
