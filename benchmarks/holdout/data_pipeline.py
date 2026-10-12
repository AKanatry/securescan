"""Holdout: a batch data pipeline / CLI (argparse, pickle, yaml, subprocess, tempfiles, class state)."""
import argparse
import base64
import os
import pickle
import random
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile

import yaml


class Config:
    def __init__(self, path):
        with open(path) as fh:
            self.data = yaml.load(fh, Loader=yaml.Loader)  # VULN: SS025

    def get(self, key, default=None):
        return self.data.get(key, default)


class SafeConfig:
    def __init__(self, path):
        with open(path) as fh:
            self.data = yaml.safe_load(fh)


class Warehouse:
    def __init__(self, db_path):
        self.conn = sqlite3.connect(db_path)

    def load(self, table, rows):
        cur = self.conn.cursor()
        cur.executemany(f"INSERT INTO {table} VALUES (?, ?)", rows)  # VULN: SS001
        self.conn.commit()

    def load_checked(self, table, rows):
        if table not in ("events", "metrics"):
            raise ValueError(table)
        cur = self.conn.cursor()
        cur.executemany(f"INSERT INTO {table} VALUES (?, ?)", rows)
        self.conn.commit()

    def count(self, table):
        return self.conn.execute("SELECT count(*) FROM " + table).fetchone()[0]  # VULN: SS001


def restore_checkpoint(blob_b64):
    return pickle.loads(base64.b64decode(blob_b64))  # VULN: SS008


def restore_checkpoint_json(blob_b64):
    import json

    return json.loads(base64.b64decode(blob_b64))


def run_step(step, input_file):
    # the step name comes from the job config: dangerous when configs are user-editable
    os.system(step + " " + input_file)  # VULN: SS002


def compress(path, out):
    subprocess.run(["gzip", "-c", path], stdout=open(out, "wb"), check=True)


def unpack(archive, dest):
    with tarfile.open(archive) as tar:
        tar.extractall(dest)  # VULN: SS031


def unpack_filtered(archive, dest):
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")


def make_scratch():
    return tempfile.mktemp(prefix="job-")  # VULN: SS028


def make_scratch_safe():
    return tempfile.mkdtemp(prefix="job-")


def new_job_id():
    return "".join(random.choice("0123456789abcdef") for _ in range(12))


def new_api_token():
    token = "".join(random.choice("0123456789abcdef") for _ in range(32))  # VULN: SS022
    return token


def cleanup(workdir):
    shutil.rmtree(workdir, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--step", default="echo")
    ap.add_argument("--checkpoint")
    args = ap.parse_args(argv)
    cfg = SafeConfig(args.config)
    if args.checkpoint:
        restore_checkpoint(args.checkpoint)
    run_step(args.step, cfg.data.get("input", "/dev/null"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
