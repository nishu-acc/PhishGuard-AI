import traceback
from ml.ensemble import HybridScorer

h = HybridScorer()
print("Initialized")
try:
    print(h.score('Your account is suspended. Click here urgently.'))
except Exception as e:
    print(traceback.format_exc())
