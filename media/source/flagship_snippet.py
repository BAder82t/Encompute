import numpy as np
import encompute
from encompute import Tensor, secret

weights = np.random.default_rng(0).normal(0, 0.3, 32)
bias = -0.2

@encompute.compile(precision=1e-3)
def score(x: secret[Tensor[32], -1.0:1.0]):
    return encompute.sigmoid(encompute.dot(weights, x) + bias)

x = np.random.default_rng(1).uniform(-1, 1, 32)
reference = score(x)                     # plaintext, for checking
result = score(x, mode="encrypted")      # CKKS on OpenFHE
