import joblib
import numpy as np
import pandas as pd
import sys

MODEL_FILE = 'stacking_classifier_full_data_model.pkl'
SCALER_FILE = 'standard_scaler_full_data.pkl'

LABEL_MAPPING = {
    0: "BENIGN",
    1: "DDoS"
}

FEATURE_COLUMNS = [
    'Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Total Length of Fwd Packets', 'Total Length of Bwd Packets', 'Fwd Packet Length Max',
    'Fwd Packet Length Min', 'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Flow IAT Max',
    'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total',
    'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags',
    'Bwd URG Flags', 'Fwd Header Length', 'Bwd Header Length', 'Min Packet Length',
    'Max Packet Length', 'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count',
    'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count',
    'ECE Flag Count', 'Down/Up Ratio', 'Fwd Header Length.1', 'Fwd Avg Bytes/Bulk',
    'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate', 'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk',
    'Bwd Avg Bulk Rate', 'Subflow Fwd Packets', 'Subflow Fwd Bytes', 'Subflow Bwd Packets',
    'Subflow Bwd Bytes', 'Init_Win_bytes_forward', 'Init_Win_bytes_backward',
    'act_data_pkt_fwd', 'min_seg_size_forward', 'Active Max', 'Active Min',
    'Idle Max', 'Idle Min'
]

USER_INPUT_STRING = "80,1338025,4,0,24,0,6,6,0,0,1337030,4,1338025,1337030,4,0,0,0,0,0,0,0,80,0,6,6,0,0,0,0,1,0,0,0,0,80,0,0,0,0,0,0,4,24,0,0,256,-1,3,20,0,0,0,0"


def load_assets():
    """Loads the trained model and scaler."""
    try:
        scaler = joblib.load(SCALER_FILE)
        model = joblib.load(MODEL_FILE)
        return scaler, model
    except FileNotFoundError as e:
        print(f"Error: Required file not found. Please ensure '{e.filename}' is in the current directory.")
        sys.exit(1)
    except Exception as e:
        print(f"An error occurred while loading assets: {e}")
        sys.exit(1)


def preprocess_input(input_str, scaler):
    """Converts the input string to a scaled array ready for prediction."""
    try:
        features = [float(x.strip()) for x in input_str.split(',')]
    except ValueError:
        print("Error: Input data contains non-numeric values.")
        sys.exit(1)
    if len(features) != len(FEATURE_COLUMNS):
        print(f"Error: Expected {len(FEATURE_COLUMNS)} features, but got {len(features)}.")
        sys.exit(1)
    input_data = np.array(features).reshape(1, -1)

    scaled_data = scaler.transform(input_data)
    
    return scaled_data


def predict(model, scaled_data):
    """Makes a prediction and returns the interpreted label."""
    numerical_prediction = model.predict(scaled_data)[0]

    final_label = LABEL_MAPPING.get(numerical_prediction, "UNKNOWN")
    return final_label, numerical_prediction


if __name__ == '__main__':
    print("--- Network Traffic Classifier Prediction ---")
    
    scaler, model = load_assets()
    print("Model and Scaler loaded successfully.")
    scaled_input = preprocess_input(USER_INPUT_STRING, scaler)
    print("Input data preprocessed and scaled.")
    result_label, result_code = predict(model, scaled_input)
    print("\n-------------------------------------------")
    print(f"Input Data: {USER_INPUT_STRING}")
    print(f"Prediction (Code {result_code}): **{result_label}**")
    print("-------------------------------------------")