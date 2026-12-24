"""Research sweep over public models and MCP servers (milestone M6, ADR 0018).

Tools for one study, not part of the installed package: they collect what ModelSentry finds
in many public artifacts in a local database, which ``analysis.ipynb`` summarises.
"""

import os

# huggingface_hub reads these when it is imported, so they are set before any module of this
# package can do that. Downloads through Xet keep parts of files in a cache of their own in
# the home directory; plain HTTP leaves nothing behind once a file is deleted.
os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")
