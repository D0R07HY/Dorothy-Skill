# CTF OSINT - Archaic Clue Decoding and Elevation Lookups

Geolocation/botany OSINT where the challenge text is written in old-fashioned or literary language (often Thai, Sanskrit-derived, or archaic English) and describes a real place or species. Two skills: **decode the clue**, **look up the right field**. See also [geolocation-and-media.md](geolocation-and-media.md) and [web-and-dns.md](web-and-dns.md).

## Table of Contents
- [Decoding Obscure Vocabulary in Clue Text](#decoding-obscure-vocabulary-in-clue-text)
- [Entity Identification From Biological Clues](#entity-identification-from-biological-clues)
- [Mountain Elevation, Prominence and Coordinates via Wikidata](#mountain-elevation-prominence-and-coordinates-via-wikidata)
- [Rejected Answer Recovery](#rejected-answer-recovery)

---

## Decoding Obscure Vocabulary in Clue Text

**Pattern:** the puzzle uses archaic/poetic words for common concepts to slow you down. Build a small glossary while reading.

| Thai clue word | Meaning | What it signals |
| --- | --- | --- |
| `ศิขรินทร์` / `ยอดศิบรินทร์` | mountain / summit (from Sanskrit *śikhara* = peak) | the answer is a mountain/peak, not a species |
| `ไตรทวาร` | three doors / gates | a three-part mechanism |
| `ปฤษฎางค์` | back | "behind / reverse" |
| `กนิษฐา` | little finger / youngest | small / last / child |
| `อเนก` | many / manifold | "many" (plural hint) |

**Method:**
1. Split the text into clauses; mark every word that is not modern everyday Thai.
2. For each archaic word, transliterate to Sanskrit/Pali root and check a Thai–Thai dictionary or the Royal Institute dictionary.
3. The **unit being asked for** is usually hidden in a verb phrase ("วัดความสูงของยอด" = measure the height of the summit, "รวมทศนิยม" = include decimals).

**Check the output type:** no decimal places mentioned → integer (e.g. `2642`); "including decimal places" → float-looking value (e.g. `4095.2` or `5.550`). This difference decides between elevation and coordinates.

---

## Entity Identification From Biological Clues

When the clue describes a **plant or animal**:

1. Translate the descriptive phrase into a taxonomy keyword (e.g. "pitcher plant that traps insects, endemic to Malaysia" → genus **Nepenthes**).
2. Identify the *secondary* species and any *hybrid* mentioned — those narrow the location far more than the main species does.
3. Use the locality facts (mountain, state, elevation) to pin the species.

Worked example:

| Clue | Fact extracted |
| --- | --- |
| Carnivorous pitcher plant, endemic to Malaysia | *Nepenthes* |
| Neighbouring species that "eats droppings/dung" | *Nepenthes lowii* (its pitchers collect tree-shrew droppings) |
| Natural hybrid in the same habitat | *N. x trusmadiensis* = *N. macrophylla* x *N. lowii* |
| Where the plant grows | **Mount Trusmadi**, Sabah, Malaysia |

> Do **not** lock onto the famous species (*N. rajah* on Mount Kinabalu) just because the genus is right. The hybrid clue is what identifies the mountain.

---

## Mountain Elevation, Prominence and Coordinates via Wikidata

For a factual number, check **Wikidata** (it is machine-readable and often what challenge authors copy):

```bash
# 1) Search the entity
curl -s "https://www.wikidata.org/w/api.php?action=wbsearchentities&search=Mount%20Trusmadi&language=en&format=json"

# 2) Fetch claims for the Q-id you found
curl -s "https://www.wikidata.org/wiki/Special:EntityData/Q<id>.json"
```

Properties that matter:

| Property | Meaning | Typical unit |
| --- | --- | --- |
| `P2044` | elevation above sea level | metres (`Q11573`) |
| `P2660` | topographic prominence | metres |
| `P625` | coordinate location | decimal degrees (lat/lon) |
| `P17` | country | entity |

Read the value with its unit and qualifier; Wikidata stores it as a `quantity` in a `mainsnak.datavalue.value.amount`.

```python
import json, urllib.request

qid = "Q..."          # from the search API
data = json.load(urllib.request.urlopen(
    f"https://www.wikidata.org/wiki/Special:EntityData/{qid}.json"))
claims = data["entities"][qid]["claims"]
for prop in ("P2044", "P2660", "P625"):
    for c in claims.get(prop, []):
        print(prop, c["mainsnak"]["datavalue"]["value"])
```

Cross-check with the Wikipedia infobox and peakbagger-style sources; then pick the format the challenge asks for.

---

## Rejected Answer Recovery

If the platform says your answer is **wrong**, do not just guess variants blindly. Follow this order:

1. **Re-read the question unit.** "highest point on the summit" may be elevation; "prominence" is a different number for the same mountain.
2. **Re-check the species → mountain mapping.** A wrong species gives a different mountain (e.g. N. rajah → Kinabalu 4,095.2 m vs N. macrophylla → Trusmadi 2,642 m). Which clue did you ignore? The hybrid clue is usually decisive.
3. **Check number formatting.** `2642` vs `2,642` vs `2642.0` — the "decimal places" wording in the prompt implies the answer has a decimal point.
4. **Check whether the answer is a coordinate pair** (`5.550,116.517`) — "including decimal places" fits coordinates better than an integer elevation.
5. **Document candidates** and their sources before submitting; keep a short table (value, source, why).

Example candidate list after the Mount Kinabalu answer was rejected:

```text
CYBERHEROCTF{2642}          elevation of Mount Trusmadi
CYBERHEROCTF{2642.0}        same as float
CYBERHEROCTF{1703}          prominence
CYBERHEROCTF{5.550,116.517} coordinates
```

**Write-up note:** record which answers were *rejected* (with the platform's response) — that is as valuable to a future solver as the correct answer.
