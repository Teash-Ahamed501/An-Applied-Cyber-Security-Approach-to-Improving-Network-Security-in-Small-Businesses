"""Model loading and batch prediction."""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple, Union

import joblib
import numpy as np
import pandas as pd

from src.utils.logger import setup_logger

logger = setup_logger(__name__)


class ModelPredictor:
    """Load persisted model artifacts and run batch inference."""

    def __init__(
        self,
        model_path: Union[str, Path],
        feature_columns_path: Union[str, Path],
    ) -> None:
        self.model_path = Path(model_path)
        self.feature_columns_path = Path(feature_columns_path)
        self.model = self._load_model()
        self.feature_columns = self._load_feature_columns()

    def _load_model(self):
        if not self.model_path.exists():
            raise FileNotFoundError(f"Model not found: {self.model_path}")
        model = joblib.load(self.model_path)
        logger.info("Loaded model from %s (%s)", self.model_path, type(model).__name__)
        return model

    def _load_feature_columns(self) -> List[str]:
        if not self.feature_columns_path.exists():
            raise FileNotFoundError(
                f"Feature columns file not found: {self.feature_columns_path}"
            )
        columns = joblib.load(self.feature_columns_path)
        if isinstance(columns, pd.Index):
            columns = columns.tolist()
        if not isinstance(columns, list):
            raise ValueError("feature_columns.pkl must contain a list of column names.")
        logger.info("Loaded %d feature columns.", len(columns))
        return columns

    def predict(self, features_df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict attack labels and confidence scores.

        Returns:
            predictions: binary/multi-class labels
            confidences: probability of positive/attack class
        """
        if features_df.empty:
            return np.array([]), np.array([])

        working = features_df.copy()
        for col in self.feature_columns:
            if col not in working.columns:
                working[col] = 0.0

        matrix = working[self.feature_columns].astype(float).replace([np.inf, -np.inf], 0.0).fillna(0.0)

        if hasattr(self.model, "predict_proba"):
            probabilities = self.model.predict_proba(matrix)
            if probabilities.shape[1] == 1:
                confidences = probabilities[:, 0]
            else:
                confidences = probabilities[:, -1]
        else:
            raw_scores = self.model.decision_function(matrix)
            confidences = 1.0 / (1.0 + np.exp(-raw_scores))

        predictions = (confidences >= 0.5).astype(int)
        if hasattr(self.model, "predict"):
            predictions = self.model.predict(matrix)

        return predictions, confidences

    def predict_from_matrix(
        self, matrix: np.ndarray
    ) -> Tuple[np.ndarray, np.ndarray]:
        """Predict directly from a preprocessed numpy matrix."""
        if matrix.size == 0:
            return np.array([]), np.array([])

        if hasattr(self.model, "predict_proba"):
            probabilities = self.model.predict_proba(matrix)
            confidences = probabilities[:, -1] if probabilities.shape[1] > 1 else probabilities[:, 0]
        else:
            raw_scores = self.model.decision_function(matrix)
            confidences = 1.0 / (1.0 + np.exp(-raw_scores))

        predictions = self.model.predict(matrix)
        return predictions, confidences
