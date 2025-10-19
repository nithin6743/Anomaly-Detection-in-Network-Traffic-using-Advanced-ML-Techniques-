from django.db import models
from django.contrib.auth.models import User

class PredictionResult(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    session_key = models.CharField(max_length=255, null=True, blank=True)
    input_data = models.TextField()
    predicted_label = models.CharField(max_length=50)
    predicted_code = models.IntegerField()
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.predicted_label} ({self.created_at.strftime('%Y-%m-%d %H:%M:%S')})"
