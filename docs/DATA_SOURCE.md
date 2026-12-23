# Where my data came from

I used the CICIDS2017 dataset from the Canadian Institute for
Cybersecurity (CIC), University of New Brunswick.

- Official dataset page: https://www.unb.ca/cic/datasets/ids-2017.html
- File I used: `MachineLearningCSV.zip` (the flow CSVs, folder
  `MachineLearningCVE`), 8 CSV files, 2,830,743 flows in total.
- I downloaded it from a pinned public mirror of the same archive
  because the official server is slow from India:
  https://huggingface.co/datasets/bencorn/CICIDS2017
- SHA-256 of the archive I used:
  `c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928`
  My `src/download_data.py` checks this checksum before extracting.

Citation: Sharafaldin, I., Lashkari, A. H., and Ghorbani, A. A. (2018).
Toward Generating a New Intrusion Detection Dataset and Intrusion
Traffic Characterization. Proceedings of the 4th International
Conference on Information Systems Security and Privacy (ICISSP), 108-116.

The raw CSVs are not committed to GitHub (they are about 850 MB). Anyone
can fetch the same data with `python src/download_data.py`.
