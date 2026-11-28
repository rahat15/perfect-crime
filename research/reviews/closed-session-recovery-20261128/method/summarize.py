"""Build the participant-level table from raw receipts. Run with the kit root as CWD."""
import csv
import json
from pathlib import Path


def main():
    results = Path("results")
    fields = ["independent_seed", "restore_condition", "exit_code", "timed_out", "requested_thread_id",
              "reported_thread_id", "provider_requests", "A_in_user_input", "B_in_user_input",
              "followup_in_user_input", "reply_acknowledged", "input_tree_equal_to_backup",
              "home_entries_before_resume", "source_backups_unchanged"]
    files = sorted(results.glob("seed-*.json"))
    with open("results.csv", "w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(fields)
        for file in files:
            trial = json.loads(file.read_bytes())
            for condition, run in trial["restores"].items():
                requests = run["provider_requests"]
                markers = requests[0]["markers_in_user_messages"] if len(requests) == 1 else {}
                inv = run["input_inventory"]
                baseline = trial["source_inventories"].get(condition)
                writer.writerow([trial["seed"], condition, run["exit_code"], run["timed_out"],
                                 run["requested_thread_id"], "|".join(run["reported_thread_ids"]) or "NA",
                                 len(requests), markers.get("A", "NA"), markers.get("B", "NA"),
                                 markers.get("probe", "NA"), run["acknowledged"],
                                 inv == baseline if baseline is not None else "NA", inv["entries"],
                                 trial["source_backups_unchanged"]])


if __name__ == "__main__":
    main()
