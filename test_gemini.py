
import os
from dotenv import load_dotenv
from google import genai

# Load API key from .env
load_dotenv()

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    print("ERROR: Gemini API key not found in .env file.")
else:
    try:
        client = genai.Client(api_key=api_key)

        response = client.models.generate_content(
            model="gemini-3.8-flash",
            contents="You are Sentinel AI. Reply with: Gemini API connection successful!"
        )

        print("\nSENTINEL AI API TEST")
        print("-------------------")
        print(response.text)

    except Exception as e:
        print("API connection failed.")
        print("Error:", str(e))
