import os
import json
from typing import Any, Optional

class LLMClientAdapter:
    """
    Adapter for Third-Party LLM services.
    Defaults to Google GenAI SDK (gemini-2.5-flash or configured LLM_MODEL) with structured JSON output.
    If no API key is provided, raises an exception so the worker cleanly uses deterministic fallback.
    """
    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None
    ):
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY")
        self.model_name = model_name or os.getenv("LLM_MODEL", "gemini-2.5-flash")
        self._genai_client = None

        if self.api_key:
            try:
                from google import genai
                self._genai_client = genai.Client(api_key=self.api_key)
            except Exception:
                self._genai_client = None

    async def generate_structured_json(self, prompt: str, schema: Any) -> str:
        """
        Invokes LLM with strict JSON schema constraints.
        Returns raw JSON string.
        """
        if not self._genai_client:
            raise RuntimeError("No LLM API key configured or google-genai client unavailable")

        # Invoke Gemini with native JSON Schema output
        response = await self._genai_client.aio.models.generate_content(
            model=self.model_name,
            contents=prompt,
            config={
                "response_mime_type": "application/json",
                "response_schema": schema,
                "temperature": 0.2,
            }
        )
        return response.text
