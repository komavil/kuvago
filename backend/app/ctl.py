# SPDX-License-Identifier: AGPL-3.0-or-later
"""kuvago-ctl (installé dans l'image : /usr/local/bin/kuvago-ctl) : secours du compte administrateur.

    docker exec kuvago kuvago-ctl enroll-code [--new]
    docker exec kuvago kuvago-ctl reset-admin
    docker exec kuvago kuvago-ctl version
"""
import sys
from pathlib import Path

from ksocle.admin.ctl import secours

# app.main n'est jamais importé ici : il ouvrirait et migrerait les bases, dans une commande au délai court
if __name__ == "__main__":
    sys.exit(secours("kuvago", str(Path(__file__).with_name("main.py"))))
