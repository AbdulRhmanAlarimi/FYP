"""
transformer_sizes.py: choose the Transformer's size without using attack data.

Trains 12 sizes on the normal training sessions and picks the one with the lowest average surprise
on the normal validation sessions.
Run: python modeling/transformer_sizes.py
"""
import itertools
import pandas as pd
from sklearn.metrics import f1_score

import evaluate as E
from evaluate import prf
from models import TransformerModel

SIZES = list(itertools.product([32, 64], [1, 2, 4], [2, 4]))    # width, layers, heads


def main():
    labels = pd.read_csv(prf.OUTPUT_DIR + "/labels.csv", index_col="session_id")
    labels["started_at"] = pd.to_datetime(labels.started_at, utc=True, format="ISO8601")
    sequences = prf.build_sequences(prf.load_events(prf.RAW_DIR))
    train, val, test = E.temporal_split(labels.loc[list(sequences)])
    normal = [s for s in test if labels.label[s] == "benign"]
    attacks = [s for s in test if labels.label[s] != "benign" and labels.attack_class[s] not in E.OUT_OF_SCOPE]
    y = pd.Series([s in attacks for s in normal + attacks], index=normal + attacks)

    rows = []
    for width, layers, heads in SIZES:
        model = TransformerModel(layers=layers, heads=heads, embed=width, hidden=2 * width)
        scores = model.fit({s: sequences[s] for s in train}).score(sequences)
        alarms = scores > scores.loc[val].quantile(E.QUANTILE)
        rows.append({"width": width, "layers": layers, "heads": heads,
                     "parameters": sum(p.numel() for p in model.net.parameters()),
                     "validation surprise": round(scores.loc[val].mean(), 4),         # the choice uses only this
                     "false alarms": f"{alarms[normal].sum()}/{len(normal)}",
                     "detected": f"{alarms[attacks].sum()}/{len(attacks)}",
                     "F1": round(100 * f1_score(y, alarms[y.index]), 1)})

    table = pd.DataFrame(rows).sort_values("validation surprise")
    print(table.to_string(index=False))
    best = table.iloc[0]
    print(f"\nChosen (lowest validation surprise): width {best.width}, {best.layers} layers, {best.heads} heads")


if __name__ == "__main__":
    main()
