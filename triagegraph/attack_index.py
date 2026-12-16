"""
Build and query a local vector index of MITRE ATT&CK techniques.

    python -m triagegraph.attack_index build
    python -m triagegraph.attack_index search "many failed SSH logins"

How it works:
  1. download the official ATT&CK data (STIX JSON) once
  2. keep every current technique and sub-technique
  3. turn each into one text document: id, name, tactics, description
  4. store them in Chroma, which embeds each document locally
  5. at query time, embed the query and return the nearest techniques
"""

import json
import re
import sys
from pathlib import Path

import chromadb
import httpx

# ── paths and constants ──────────────────────────────────────────

DATA_DIR = Path(__file__).parent.parent / "data"
RAW_PATH = DATA_DIR / "raw" / "enterprise-attack.json"
INDEX_DIR = DATA_DIR / "attack_index"

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
COLLECTION_NAME = "attack_techniques"

# The embedding model only reads the first few hundred words of a document,
# so there is no point storing the full multi-page description.
MAX_DESC_CHARS = 1000


# ── step 1: download ─────────────────────────────────────────────

def download_attack_data() -> None:
    """Download the Enterprise ATT&CK dataset once and cache it on disk."""
    if RAW_PATH.exists():
        return
    RAW_PATH.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading ATT&CK data to {RAW_PATH} (large file, one time only)...")
    response = httpx.get(ATTACK_URL, timeout=180, follow_redirects=True)
    response.raise_for_status()
    RAW_PATH.write_bytes(response.content)


# ── step 2: parse ────────────────────────────────────────────────

def _clean(text: str) -> str:
    """Strip citation markers and markdown links so the text embeds cleanly."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text)           # (Citation: ...)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)     # [text](url) -> text
    text = re.sub(r"</?code>", "", text)
    return re.sub(r"\s+", " ", text).strip()


def load_techniques() -> list[dict]:
    """Return every current technique and sub-technique as a plain dict."""
    bundle = json.loads(RAW_PATH.read_text())
    techniques = []
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        # the ATT&CK id (like T1110.001) and page url live in external_references
        ref = next(
            (r for r in obj.get("external_references", [])
             if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ref or not ref.get("external_id"):
            continue

        tactics = [
            p["phase_name"]
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]

        techniques.append({
            "id":          ref["external_id"],
            "name":        obj["name"],
            "tactics":     tactics,
            "url":         ref.get("url", ""),
            "description": _clean(obj.get("description", "")),
        })
    return techniques


# ── step 3 + 4: build the index ──────────────────────────────────

def build_index() -> None:
    download_attack_data()
    techniques = load_techniques()
    print(f"Parsed {len(techniques)} current techniques and sub-techniques.")

    client = chromadb.PersistentClient(path=str(INDEX_DIR))

    # rebuild from scratch so running this twice never duplicates anything
    try:
        client.delete_collection(COLLECTION_NAME)
    except Exception:
        pass
    collection = client.create_collection(COLLECTION_NAME)

    ids, documents, metadatas = [], [], []
    for t in techniques:
        tactic_text = ", ".join(t["tactics"])
        documents.append(
            f"{t['id']} {t['name']} (tactics: {tactic_text}). "
            f"{t['description'][:MAX_DESC_CHARS]}"
        )
        ids.append(t["id"])
        # Chroma metadata must be plain strings/numbers, so tactics become text
        metadatas.append({
            "technique_id": t["id"],
            "name":         t["name"],
            "tactics":      tactic_text,
            "url":          t["url"],
        })

    # first call downloads the small local embedding model (one time)
    batch = 100
    for i in range(0, len(ids), batch):
        collection.add(
            ids=ids[i:i + batch],
            documents=documents[i:i + batch],
            metadatas=metadatas[i:i + batch],
        )
    print(f"Indexed {collection.count()} techniques into {INDEX_DIR}")


# ── step 5: search ───────────────────────────────────────────────

def search_attack(query: str, k: int = 3) -> list[dict]:
    """
    Return the k techniques closest in meaning to the query.
    'distance' is how far apart they sit on the map: lower means closer.
    """
    client = chromadb.PersistentClient(path=str(INDEX_DIR))
    try:
        collection = client.get_collection(COLLECTION_NAME)
    except Exception:
        raise RuntimeError(
            "ATT&CK index not found. Build it first: "
            "python -m triagegraph.attack_index build"
        )

    result = collection.query(query_texts=[query], n_results=k)

    hits = []
    for meta, doc, dist in zip(
        result["metadatas"][0], result["documents"][0], result["distances"][0]
    ):
        hits.append({
            "technique_id":   meta["technique_id"],
            "technique_name": meta["name"],
            "tactic":         meta["tactics"],
            "url":            meta["url"],
            "distance":       round(dist, 3),
            "snippet":        doc[:300],
        })
    return hits


# ── command line ─────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "build":
        build_index()
    elif len(sys.argv) >= 3 and sys.argv[1] == "search":
        for hit in search_attack(" ".join(sys.argv[2:])):
            print(f"{hit['technique_id']:<10} {hit['technique_name']:<45} "
                  f"dist={hit['distance']}  [{hit['tactic']}]")
    else:
        print("usage:\n  python -m triagegraph.attack_index build\n"
              '  python -m triagegraph.attack_index search "your query"')