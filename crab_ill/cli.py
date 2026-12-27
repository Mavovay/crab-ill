"""CLI for crab-il"""

import getopt
import sys

USAGE = (
    "Usage: python main.py "
    "[-p|--passive-scan] [-a|--active-scan] [-g|--global-scan] "
    "[-n|--number-page N] [-l|--limit N] [-o|--output FILE] [-v|--verbose] [-h|--help]"
)


def parse_args():
    config = {
        "mode": "passive",   # passive (default), active, or global
        "number_page": 10,
        "limit": None,
        "output": None,
        "verbose": False,
        "check_deep_paths": False,   # enabled by -a/--active-scan
    }

    try:
        opts, args = getopt.getopt(
            sys.argv[1:],
            "hpagn:l:o:v",
            [
                "help",
                "passive-scan",
                "active-scan",
                "global-scan",
                "number-page=",
                "limit=",
                "output=",
                "verbose",
            ],
        )
    except getopt.GetoptError as exc:
        print(f"Error: {exc}\n{USAGE}", file=sys.stderr)
        sys.exit(2)

    for o, a in opts:
        if o in ("-h", "--help"):
            print(USAGE)
            sys.exit(0)
        elif o in ("-p", "--passive-scan"):
            config["mode"] = "passive"
        elif o in ("-a", "--active-scan"):
            config["mode"] = "active"
        elif o in ("-g", "--global-scan"):
            config["mode"] = "global"
        elif o in ("-n", "--number-page"):
            config["number_page"] = int(a)
        elif o in ("-l", "--limit"):
            config["limit"] = int(a)
        elif o in ("-o", "--output"):
            config["output"] = a
        elif o in ("-v", "--verbose"):
            config["verbose"] = True
        elif o in ("-a", "--active-scan"):
            config["mode"] = "active"
            config["check_deep_paths"] = True
        else:
            assert False, f"unhandled option: {o}"

    return config
