"""evaluate_models.py — Formal evaluation of all ML models with charts."""
import os
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_curve, auc, 
    accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
)
from sklearn.model_selection import train_test_split

import sys
sys.path.insert(0, os.path.dirname(__file__))
from ml.classifier import PhishingClassifier
from ml.ensemble import HybridScorer

os.makedirs("models", exist_ok=True)

# Dark theme for plots
plt.style.use('dark_background')

# Load the test set (reconstructing the 80/10/10 split from train_sklearn.py)
try:
    data = pd.read_csv("data/raw/master_dataset.csv")
    X = data["text"].tolist()
    y = data["label"].tolist()
    
    # Needs to match exact random state 42 from training
    from sklearn.utils import resample
    majority = data[data.label == 0]
    minority = data[data.label == 1]
    
    if len(majority) > len(minority):
        majority = resample(majority, replace=False, n_samples=len(minority), random_state=42)
    else:
        minority = resample(minority, replace=False, n_samples=len(majority), random_state=42)
        
    balanced = pd.concat([majority, minority]).sample(frac=1, random_state=42).reset_index(drop=True)
    X = balanced["text"].tolist()
    y = balanced["label"].tolist()

    X_train, X_temp, y_train, y_temp = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    X_val, X_test, y_val, y_test = train_test_split(X_temp, y_temp, test_size=0.5, stratify=y_temp, random_state=42)
    print(f"Loaded {len(X_test)} test samples for evaluation.")
    
except Exception as e:
    print(f"Could not load test set exactly. Create data first. Error: {e}")
    sys.exit(1)

# Initialize and load models
clf = PhishingClassifier(model_path="models/")
scorer = HybridScorer(model_path="models/", use_transformer=True)

try:
    clf.load_models()
    scorer.load()
except Exception as e:
    print("Models not found. Train first.")
    sys.exit(1)

X_test_mat = clf.build_feature_matrix(X_test)
results = {}

print("\nGenerating predictions on Test Set...")

# Evaluate sklearn models
for name, model in clf.models.items():
    print(f"  Evaluating {name}...")
    y_pred = model.predict(X_test_mat)
    y_prob = model.predict_proba(X_test_mat)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    try:
        roc_auc = roc_auc_score(y_test, y_prob)
    except:
        roc_auc = 0.5
        
    results[name] = {
        "y_pred": y_pred,
        "y_prob": y_prob,
        "acc": acc, "prec": prec, "rec": rec, "f1": f1, "auc": roc_auc
    }

# Evaluate Hybrid Ensemble
print("  Evaluating Hybrid Ensemble...")
y_pred_ens = []
y_prob_ens = []
for i, text in enumerate(X_test):
    if (i+1) % 100 == 0:
        print(f"    Scoring {i+1} / {len(X_test)}")
    res = scorer.score(text, include_transformer=True)
    prob = res["final_probability"]
    y_prob_ens.append(prob)
    y_pred_ens.append(1 if prob >= 0.5 else 0)
    
acc = accuracy_score(y_test, y_pred_ens)
prec = precision_score(y_test, y_pred_ens, zero_division=0)
rec = recall_score(y_test, y_pred_ens, zero_division=0)
f1 = f1_score(y_test, y_pred_ens, zero_division=0)
try:
    roc_auc = roc_auc_score(y_test, y_prob_ens)
except:
    roc_auc = 0.5

results["Hybrid Ensemble"] = {
    "y_pred": y_pred_ens, "y_prob": y_prob_ens,
    "acc": acc, "prec": prec, "rec": rec, "f1": f1, "auc": roc_auc
}

# 1. Print formatted comparison table
print("\n" + "="*80)
print(f"{'Model':<25} | {'Acc':>8} | {'Prec':>8} | {'Rec':>8} | {'F1':>8} | {'AUC':>8}")
print("-" * 80)
for name, m in results.items():
    clean_name = name.replace("_", " ").title()
    print(f"{clean_name:<25} | {m['acc']:>8.4f} | {m['prec']:>8.4f} | {m['rec']:>8.4f} | {m['f1']:>8.4f} | {m['auc']:>8.4f}")
print("="*80)

# 2. Confusion Matrices (matplotlib)
fig, axes = plt.subplots(2, 2, figsize=(12, 10))
fig.suptitle('Confusion Matrices on Test Set', fontsize=16, color='#00d4ff')
cmap = plt.cm.Blues

plot_idx = 0
for name in ["logistic_regression", "random_forest", "xgboost", "Hybrid Ensemble"]:
    if name not in results: continue
    ax = axes[plot_idx // 2, plot_idx % 2]
    cm = confusion_matrix(y_test, results[name]["y_pred"])
    
    im = ax.imshow(cm, interpolation='nearest', cmap=cmap)
    
    ax.set_title(name.replace("_", " ").title(), color='white')
    tick_marks = np.arange(2)
    ax.set_xticks(tick_marks)
    ax.set_yticks(tick_marks)
    ax.set_xticklabels(["Legit", "Phishing"])
    ax.set_yticklabels(["Legit", "Phishing"])
    
    thresh = cm.max() / 2.
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, format(cm[i, j], 'd'),
                    ha="center", va="center",
                    color="white" if cm[i, j] > thresh else "black")
    plot_idx += 1

plt.tight_layout()
plt.savefig("models/confusion_matrix.png", dpi=300, bbox_inches='tight')
print("Saved models/confusion_matrix.png")

# 3. ROC Curves (matplotlib)
plt.figure(figsize=(10, 8))
colors = ['#00d4ff', '#ff2d55', '#00ff88', '#ffb800', '#a855f7']

for i, (name, m) in enumerate(results.items()):
    fpr, tpr, _ = roc_curve(y_test, m["y_prob"])
    clean_name = name.replace("_", " ").title()
    plt.plot(fpr, tpr, color=colors[i % len(colors)], lw=2, 
             label=f"{clean_name} (AUC = {m['auc']:.4f})")

plt.plot([0, 1], [0, 1], color='gray', lw=2, linestyle='--')
plt.xlim([0.0, 1.0])
plt.ylim([0.0, 1.05])
plt.xlabel('False Positive Rate', color='white')
plt.ylabel('True Positive Rate', color='white')
plt.title('Receiver Operating Characteristic (ROC) Curves', color='#00d4ff', fontsize=16)
plt.legend(loc="lower right", facecolor='#0a0e1a', edgecolor='#334155')
plt.grid(True, linestyle=':', alpha=0.3)
plt.tight_layout()
plt.savefig("models/roc_curves.png", dpi=300, facecolor='#0a0e1a')
print("Saved models/roc_curves.png")

print("\nEvaluation Complete.")
