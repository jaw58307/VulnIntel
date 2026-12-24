"""Small HTTP load probe using no live source calls."""

import argparse
import concurrent.futures
import urllib.request


def probe(url: str) -> int:
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.status


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://localhost:8000/health")
    parser.add_argument("--requests", type=int, default=100)
    args = parser.parse_args()
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        statuses = list(pool.map(lambda _: probe(args.url), range(args.requests)))
    print(f"Requests: {len(statuses)}")
    print(f"Success: {sum(status == 200 for status in statuses)}")


if __name__ == "__main__":
    main()
