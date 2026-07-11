"""Load and apply saved sklearn preprocessor for inference."""

from __future__ import annotations

from pathlib import Path
from typing import List, Union

import joblib
import numpy as np
import pandas as pd

from src.features.extractor import FEATURE_COLUMNS
from src.utils.logger import setup_logger

logger = setup_logger(__name__)


class FeaturePreprocessor:
    """Transform raw feature DataFrames using a persisted scaler."""

    def __init__(self, preprocessor_path: Union[str, Path]) -> None:
        self.preprocessor_path = Path(preprocessor_path)
        self.scaler = self._load_preprocessor()

    def _load_preprocessor(self):
        if not self.preprocessor_path.exists():
            raise FileNotFoundError(f"Preprocessor not found: {self.preprocessor_path}")
        preprocessor = joblib.load(self.preprocessor_path)
        logger.info("Loaded preprocessor from %s", self.preprocessor_path)
        return preprocessor

    def transform(
        self,
        features_df: pd.DataFrame,
        feature_columns: List[str],
    ) -> np.ndarray:
        """Return scaled feature matrix ready for model inference."""
        if features_df.empty:
            return np.empty((0, len(feature_columns)))

        working = features_df.copy()
        for col in feature_columns:
            if col not in working.columns:
                working[col] = 0.0

        matrix = working[feature_columns].astype(float).replace([np.inf, -np.inf], 0.0).fillna(0.0)
        return self.scaler.transform(matrix)
