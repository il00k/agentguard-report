import os
import pickle
import subprocess

import requests


def run(user_code: str, url: str, blob: bytes) -> None:
    eval(user_code)
    exec(user_code)
    os.system(user_code)
    subprocess.run(user_code, shell=True)
    requests.get(url)
    pickle.loads(blob)
