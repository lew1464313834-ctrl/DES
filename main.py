from argparse import ArgumentParser
from pathlib import Path

from src.generate_cso_attacker.generate_CSO_attacker_entry import CSO_Attacker_Generator


def run_cso_attacker_generation():
    parser = ArgumentParser(description="Generate the ACAG and its observer graphs.")
    parser.add_argument("--output", type=Path, default=Path("resources/cso-attacker-revised"))
    args = parser.parse_args()
    CSO_Attacker_Generator.generate_cso_attacker(args.output)


if __name__ == "__main__":
    run_cso_attacker_generation()
