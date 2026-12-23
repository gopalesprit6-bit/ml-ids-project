"""Download the CICIDS2017 MachineLearningCSV archive.

Original publisher: Canadian Institute for Cybersecurity (CIC),
University of New Brunswick. Official page:
https://www.unb.ca/cic/datasets/ids-2017.html

I download from a pinned public Hugging Face mirror of the same archive
because the official server is slow from India. The SHA-256 below is the
checksum of the archive I actually used; the script refuses to continue
if the downloaded file does not match it.
"""
import hashlib
import os
import urllib.request
import zipfile

URL = ("https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/"
       "811c007f08d693a8a8b4226c197c138391806ce6/csvs/MachineLearningCSV.zip")
SHA256 = "c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928"
HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "..", "data", "raw")


def main():
    os.makedirs(RAW, exist_ok=True)
    archive = os.path.join(RAW, "MachineLearningCSV.zip")
    if not os.path.exists(archive):
        print("Downloading MachineLearningCSV.zip (about 225 MB)...")
        urllib.request.urlretrieve(URL, archive)
    digest = hashlib.sha256()
    with open(archive, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    if digest.hexdigest() != SHA256:
        raise SystemExit("Checksum mismatch - the downloaded file is not the one I used.")
    print("Checksum verified.")
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(RAW)
    print("Extracted to", os.path.join(RAW, "MachineLearningCVE"))


if __name__ == "__main__":
    main()
