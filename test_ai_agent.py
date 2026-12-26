
from ai_agent import investigate_security_event

test_event = {
    "username": "TestUser",
    "failed_attempts": 5,
    "unknown_device": True,
    "unusual_location": True,
    "risk_score": 90,
    "risk_level": "HIGH"
}

result = investigate_security_event(test_event)

print("\n===== SENTINEL AI INVESTIGATION =====\n")
print(result)
