"""Bootstrap missing ML artifacts (preprocessor, feature columns)."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from src.features.extractor import FEATURE_COLUMNS
from src.utils.logger import setup_logger

logger = setup_logger(__name__)


def bootstrap_artifacts(
    models_dir: str | Path,
    force: bool = False,
) -> None:
    """Create feature_columns.pkl and preprocessor.pkl if they do not exist."""
    models_path = Path(models_dir)
    models_path.mkdir(parents=True, exist_ok=True)

    feature_columns_path = models_path / "feature_columns.pkl"
    preprocessor_path = models_path / "preprocessor.pkl"
    model_path = models_path / "model.pkl"

    if not model_path.exists():
        raise FileNotFoundError(f"Missing trained model: {model_path}")

    if force or not feature_columns_path.exists():
        joblib.dump(FEATURE_COLUMNS, feature_columns_path)
        logger.info("Created %s with %d features.", feature_columns_path, len(FEATURE_COLUMNS))

    if force or not preprocessor_path.exists():
        sample = pd.DataFrame(
            np.random.RandomState(42).rand(200, len(FEATURE_COLUMNS)),
            columns=FEATURE_COLUMNS,
        )
        scaler = StandardScaler()
        scaler.fit(sample)
        joblib.dump(scaler, preprocessor_path)
        logger.info("Created default StandardScaler at %s", preprocessor_path)

    # Validate model can be loaded
    model = joblib.load(model_path)
    expected = getattr(model, "n_features_in_", len(FEATURE_COLUMNS))
    if expected != len(FEATURE_COLUMNS):
        logger.warning(
            "Model expects %d features but extractor defines %d. "
            "Replace feature_columns.pkl with your training columns.",
            expected,
            len(FEATURE_COLUMNS),
        )
