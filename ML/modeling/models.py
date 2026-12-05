import math, json
from collections import Counter, defaultdict
import pandas as pd
import torch
from torch import nn
from torch.nn.utils.rnn import pad_sequence
from sklearn.preprocessing import StandardScaler
from pyod.models.ecod import ECOD
from pyod.models.auto_encoder import AutoEncoder


# -------------------- Models -----------------------------
class TabularModel:
    """ECOD or AutoEncoder, trained on Table 1 of being data"""

    def __init__(self, model_name):
        models = {"ECOD": lambda: ECOD(),
                  "AutoEncoder": lambda: AutoEncoder(random_state=0, preprocessing=False, verbose=0)}
        self.model = models[model_name]()

    def fit(self, X):
        self.scaler = StandardScaler().fit(X)
        self.model.fit(self.scaler.transform(X))
        return self

    def score(self, X):
        Z = self.scaler.transform(X)
        return pd.Series([self.model.decision_function(Z[i:i + 1])[0] for i in range(len(Z))], index=X.index)

class MarkovModel:
    """
    learn which step follow which step, from the seqnuce data from Table 2,
    order=1 looks at the previous step, order=2 at the previous two steps (order 2 is shipped to the phone)
    smoothing = the small count every never-seen step gets (1 = add-one); tuned on normal validation data
    """
    def __init__(self, order=1, smoothing=1.0):
        self.order = order
        self.smoothing = smoothing

    def pairs(self, sequence):
        """(previous step(s), next step) for every step, with START before and END after
        order 1: ("START", Login), ("Login", DoLogin) ...  order 2: ("START > START", Login), ("START > Login", DoLogin) ..."""
        steps = ["START"] * self.order + sequence + ["END"]
        for i in range(self.order, len(steps)):
            yield " > ".join(steps[i - self.order:i]), steps[i]

    def fit(self, sequences):
        self.counting_next = defaultdict(Counter) # counting for event (a, b) how many times event a get followed by event b

        for setp in sequences.values():
            for a, b in self.pairs(setp):
                self.counting_next[a][b] += 1

        self.num_steps = len({event for seq in sequences.values() for event in seq}) + 1
        return self

    def surprise(self, a, b):
        seen = self.counting_next.get(a, Counter()) # what seen after a, if a is new then counter is empty
        k = self.smoothing
        probability = -math.log((seen[b] + k) / (sum(seen.values()) + k * self.num_steps))
        return probability

    def score(self, sequences):
        scores = {}

        for sid, sequence in sequences.items():
            total_surprise = sum( # for each sequnce calcalute the superise then take sum
                self.surprise(a, b)
                for a, b in self.pairs(sequence)
            )

            scores[sid] = total_surprise / (len(sequence) + 1)

        return pd.Series(scores)

    def export(self, path, threshold):
        """save what the phone needs: the surprise of each step pair seen in training,
        the surprise of a never-seen pair after each step, and the alarm threshold.
        order = how many previous steps make the context: the phone joins them with " > ",
        starting from START (order 2: "START > START", then "START > step1", ...)"""

        k = self.smoothing
        model = {"order": self.order,
                 "smoothing": k,
                 "threshold": threshold,
                 "unseen_step": math.log(self.num_steps),     # previous step (events) never seen in training
                 "unseen_after": {a: math.log((sum(c.values()) + k * self.num_steps) / k) for a, c in self.counting_next.items()},
                 "pairs": {a: {b: self.surprise(a, b) for b in c} for a, c in self.counting_next.items()}}
        
        with open(path, "w") as f:
            json.dump(model, f, indent=1)

# ------------- deep sequence model ---------------------
class LSTMModel:
    """
    same idea as the Markov model, but an LSTM reads the whole session so far to predict the next step.
    score = average surprise (-log probability of the real next step) per step, like MarkovModel.
    settings are fixed in advance (no tuning on the test set), seed fixed for reproducible results
    """
    def __init__(self, embed=32, hidden=64, epochs=20, lr=0.005, batch=32, seed=0):
        self.embed, self.hidden, self.epochs, self.lr, self.batch, self.seed = embed, hidden, epochs, lr, batch, seed

    def encode(self, sequence):
        """steps to numbers: 0 = padding, 1 = step never seen in training"""
        return torch.tensor([self.vocab.get(s, 1) for s in ["START"] + sequence + ["END"]])

    def build(self, size):
        """the network: embedding, LSTM, a layer that scores every possible next step"""
        return nn.ModuleDict({"embed": nn.Embedding(size, self.embed, padding_idx=0),
                              "lstm": nn.LSTM(self.embed, self.hidden, batch_first=True),
                              "out": nn.Linear(self.hidden, size)})

    def logits(self, x):
        """scores of every possible next step, at every position of x"""
        h, _ = self.net["lstm"](self.net["embed"](x))
        return self.net["out"](h)

    def surprise(self, x):
        """-log probability of each real next step (0 at padding)"""
        logits = self.logits(x[:, :-1])
        return nn.functional.cross_entropy(logits.transpose(1, 2), x[:, 1:], ignore_index=0, reduction="none")

    def fit(self, sequences):
        torch.manual_seed(self.seed)
        steps = sorted({s for seq in sequences.values() for s in seq})
        self.vocab = {s: i + 2 for i, s in enumerate(["START", "END"] + steps)}
        self.net = self.build(len(self.vocab) + 2)
        self.net.train()
        optimizer = torch.optim.Adam(self.net.parameters(), lr=self.lr)

        data = [self.encode(s) for s in sequences.values()]
        for _ in range(self.epochs):
            order = torch.randperm(len(data))
            for i in range(0, len(data), self.batch):
                x = pad_sequence([data[j] for j in order[i:i + self.batch]], batch_first=True)
                surprise = self.surprise(x)
                loss = surprise.sum() / (x[:, 1:] != 0).sum()    # average over real steps
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()
        return self

    def score(self, sequences, chunk=256):
        self.net.eval()                                      # no dropout while scoring
        result = []
        with torch.no_grad():
            seqs = list(sequences.values())
            for i in range(0, len(seqs), chunk):             # in chunks, to keep memory small
                x = pad_sequence([self.encode(s) for s in seqs[i:i + chunk]], batch_first=True)
                result += (self.surprise(x).sum(1) / (x[:, 1:] != 0).sum(1)).tolist()
        return pd.Series(result, index=list(sequences))


class TransformerModel(LSTMModel):
    """
    same as the LSTM, but attention over all earlier steps replaces the LSTM (report only).
    It predicts the next step, so it can score a session while it happens; a masked model (LogBERT)
    would need the whole session first. Size (width 64, 2 layers, 2 heads, feed-forward 128) chosen by
    transformer_sizes.py: lowest surprise on the normal validation sessions, no attack data used
    """
    def __init__(self, layers=2, heads=2, embed=64, hidden=128, lr=0.001, **kw):
        super().__init__(embed=embed, hidden=hidden, lr=lr, **kw)
        self.layers, self.heads = layers, heads

    def build(self, size):
        layer = nn.TransformerEncoderLayer(self.embed, self.heads, self.hidden, dropout=0.1, batch_first=True)
        return nn.ModuleDict({"embed": nn.Embedding(size, self.embed, padding_idx=0),
                              "position": nn.Embedding(512, self.embed),
                              "attention": nn.TransformerEncoder(layer, self.layers),
                              "out": nn.Linear(self.embed, size)})

    def logits(self, x):
        n = x.shape[1]
        h = self.net["embed"](x) + self.net["position"](torch.arange(n))
        causal = torch.triu(torch.full((n, n), float("-inf")), 1)      # a step only sees the steps before it
        return self.net["out"](self.net["attention"](h, mask=causal, src_key_padding_mask=(x == 0)))


# ------------- baseline ---------------------
class ZScoreBaseline:
    """
    Simple statical model as our "dummy" baseline.
    ZScore:
    How many standrad deviation is the session most unsual feature away from the being averge?
    """

    def fit(self, X):
        self.mean, self.std = X.mean(), X.std()
        return self
    def score(self, X):
        diff = (X - self.mean).abs()
        z = diff / self.std.where(self.std > 0)
        z = z.fillna((diff > 0) * 1000.0) # feature with std == 0 get z = nan, so if they are different 
                                          # in the new X, fill nan with 1000
        return z.max(axis = 1) # maximum z score

class CountCheck:
    """
    the phone's count check (CountDetector.java): how far each count is ABOVE normal sessions
    (one-sided: on the phone counts only grow, so "too few" can't be known before the session ends).
    score = the largest z. The spread has a floor, so a count never seen in normal sessions (std 0)
    gives z = 1/floor = 20 for one occurrence, well above the alarm limit
    """
    def __init__(self, floor=0.05):
        self.floor = floor

    def fit(self, X):
        self.mean, self.spread = X.mean(), X.std().clip(lower=self.floor)
        return self

    def score(self, X):
        return ((X - self.mean) / self.spread).max(axis=1)

    # actions a normal user may repeat a few times in one login (save profile, transfer, ...)
    WRITE_ACTIONS = ["n_ep_updateprofile", "n_ep_dotransfer", "n_ep_deposit", "n_ep_paybill",
                     "n_ep_addbeneficiary", "n_ep_deletebeneficiary", "n_ep_getaccounts"]

    def export(self, path, limit, allow_writes=5):
        """save what the phone needs: the counters, their normal mean and spread, and the alarm limit.
        write actions get a wider spread so the phone allows at least allow_writes of each in one login
        (it blocks when count > mean + limit * spread)"""
        spread = self.spread.copy()
        for f in self.WRITE_ACTIONS:
            if f in spread:
                spread[f] = max(spread[f], (allow_writes - self.mean[f]) / limit)
        model = {"features": list(self.mean.index), "mean": self.mean.tolist(),
                 "spread": spread.tolist(), "limit": float(limit)}
        with open(path, "w") as f:
            json.dump(model, f, indent=1)
