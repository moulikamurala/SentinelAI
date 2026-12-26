
from google import genai
from dotenv import load_dotenv
import os
import time
import json

# Load environment variables
load_dotenv()

# Get Gemini API key
api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    raise ValueError("Gemini API key not found in .env")

# Create Gemini client
client = genai.Client(api_key=api_key)


def investigate_security_event(event):

    # Security investigation prompt
    prompt = f"""
You are Sentinel AI, a cybersecurity SOC investigation assistant.

Analyze ONLY the supplied security event data.

SECURITY EVENT:
{json.dumps(event, indent=2)}

Provide these sections:

1. INCIDENT SUMMARY
2. SECURITY EVIDENCE
3. THREAT ASSESSMENT
4. RISK EXPLANATION
5. RECOMMENDED SECURITY ACTIONS
6. FALSE POSITIVE POSSIBILITY

STRICT RULES:

- Use ONLY the information explicitly provided in SECURITY EVENT.
- Never assume or invent IP addresses, locations, timestamps,
  device names, browser details, or network information.
- A True value for unknown_device only means the device is
  marked as unknown. Do not invent device details.
- A True value for unusual_location only means the location
  is flagged as unusual. Do not claim a specific location.
- Do not describe an event as brute-force or account takeover
  as a confirmed attack.
- Clearly separate FACTS from POSSIBILITIES.
- Do not convert possibilities into facts.
- If information is missing, write "Not available in supplied evidence."
- Do not change the calculated risk score or risk level.
- Do not invent additional security evidence.
- Do not execute any security action.
- All response actions require human approval.
- Keep the analysis professional, clear and evidence-based.
"""

    # Primary and fallback models
    models_to_try = [
    "gemini-3.8-flash"
]
    last_error = None

    # Try each model
    for model_name in models_to_try:

        print(f"\nTrying Gemini model: {model_name}")

        # Two attempts per model
        for attempt in range(1):

            try:

                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt
                )

                if response.text:

                    print(
                        f"Gemini analysis successful using {model_name}"
                    )

                    return response.text

                return "AI returned an empty response."

            except Exception as error:

                last_error = error

                print(
                    f"{model_name} failed. "
                    f"Attempt {attempt + 1}/2"
                )

                print(f"Error: {error}")

                # Wait before retrying
                if attempt == 0:

                    print("Retrying after 5 seconds...")

                    time.sleep(5)

        print(f"Switching from {model_name} to next model...")
            # Handle Gemini API quota and connection errors
    error_message = str(last_error)

    if "429" in error_message or "RESOURCE_EXHAUSTED" in error_message:

        return (
            "Gemini AI analysis is temporarily unavailable because "
            "the daily API quota has been exceeded. "
            "The Five-Agent Security Analysis is still available. "
            "Please try Gemini again after the quota resets."
        )

    return (
        "Gemini AI investigation is temporarily unavailable. "
        "Please try again later. "
        "The Five-Agent Security Analysis is still available."
    )