from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from .models import PredictionResult
import joblib
import numpy as np
import os
from django.db.models import Count
import json

MODEL_FILE = os.path.join('model', 'stacking_classifier_full_data_model.pkl')
SCALER_FILE = os.path.join('model', 'standard_scaler_full_data.pkl')

LABEL_MAPPING = {0: "BENIGN", 1: "DDoS"}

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

def load_assets():
    scaler = joblib.load(SCALER_FILE)
    model = joblib.load(MODEL_FILE)
    return scaler, model

scaler, model = load_assets()

# Create your views here.
def userhome(request):
    user = request.user
    return render(request, 'User/userhome.html', {'user':user})

@login_required
def prediction(request):
    result = None
    if request.method == "POST":
        user_input = request.POST.get('features')
        try:
            features = [float(x.strip()) for x in user_input.split(',')]
            if len(features) != len(FEATURE_COLUMNS):
                raise ValueError("Invalid feature length")
        except Exception as e:
            return render(request, 'user/prediction.html', {
                'error': f"Invalid input format: {e}"
            })

        scaled_data = scaler.transform(np.array(features).reshape(1, -1))
        pred_code = int(model.predict(scaled_data)[0])
        pred_label = LABEL_MAPPING.get(pred_code, "UNKNOWN")

        PredictionResult.objects.create(
            user=request.user,
            session_key=request.session.session_key,
            input_data=user_input,
            predicted_label=pred_label,
            predicted_code=pred_code
        )

        result = pred_label

    return render(request, 'user/prediction.html', {'result': result})

def datavisulization(request):
    return render(request, 'User/datavisulization.html')

def exsisting(request):
    return render(request, 'User/exsisting.html')

def proposed(request):
    return render(request, 'User/proposed.html')

def history(request):
    recent_results = PredictionResult.objects.filter(user=request.user).order_by('-created_at')
    return render(request, 'User/history.html', {'recent_results': recent_results})

@login_required
def analytics(request):
    user = request.user
    user_predictions = PredictionResult.objects.filter(user=user).order_by('created_at')

    # Count per label (for bar & pie charts)
    label_counts = (
        user_predictions.values('predicted_label')
        .annotate(total=Count('predicted_label'))
        .order_by('predicted_label')
    )

    labels = [item['predicted_label'] for item in label_counts]
    counts = [item['total'] for item in label_counts]

    # Prepare data for line chart (predictions over time)
    line_labels = [p.created_at.strftime('%Y-%m-%d %H:%M') for p in user_predictions]
    line_data = [p.predicted_code for p in user_predictions]  # 0 = BENIGN, 1 = DDoS

    context = {
        'bar_labels': json.dumps(labels),
        'bar_counts': json.dumps(counts),
        'pie_labels': json.dumps(labels),
        'pie_counts': json.dumps(counts),
        'line_labels': json.dumps(line_labels),
        'line_data': json.dumps(line_data),
    }

    return render(request, 'user/analytics.html', context)