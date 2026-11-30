import asyncio

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class ModelError(Exception):
    def __init__(self, code, message, status=503):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


class ModelTag(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str
    digest: str = Field(min_length=1)
    size: int = 0
    details: dict = Field(default_factory=dict)


class Tags(BaseModel):
    models: list[ModelTag]


class Ollama:
    def __init__(self, settings, client):
        self.settings, self.client = settings, client

    async def installed_tags(self):
        try:
            response = await self.client.get("/api/tags", timeout=3)
            response.raise_for_status()
            return Tags.model_validate(response.json()).models
        except httpx.TimeoutException as error:
            raise ModelError("ollama_unavailable", "Ollama did not respond to the model check.") from error
        except httpx.HTTPError as error:
            raise ModelError("ollama_unavailable", "Local Ollama is unavailable. Start Ollama and retry.") from error
        except (ValueError, ValidationError) as error:
            raise ModelError("invalid_ollama_response", "Ollama returned an invalid model list.", 502) from error

    async def installed_model(self):
        models = await self.installed_tags()
        for model in models:
            if model.name == self.settings.ollama_model:
                return model.model_dump()
        raise ModelError("model_missing", "The configured model is not installed in local Ollama.")

    async def installed_embedding_model(self):
        models = await self.installed_tags()
        for model in models:
            if model.name == self.settings.ollama_embed_model:
                return model.model_dump()
        raise ModelError("embed_model_missing", "The configured embedding model is not installed in local Ollama.")

    async def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        try:
            async with asyncio.timeout(self.settings.ollama_timeout_seconds):
                response = await self.client.post(
                    "/api/embed",
                    json={"model": self.settings.ollama_embed_model, "input": texts},
                )
                if response.status_code == 404:
                    raise ModelError("embed_model_missing", "The configured embedding model is not installed in local Ollama.")
                response.raise_for_status()
                data = response.json()
                embeddings = data.get("embeddings") if isinstance(data, dict) else None
                if (
                    not isinstance(embeddings, list)
                    or len(embeddings) != len(texts)
                    or any(not isinstance(vec, list) or not vec for vec in embeddings)
                ):
                    raise ValueError("Invalid embedding vector payload")
                return embeddings
        except ModelError:
            raise
        except (TimeoutError, httpx.TimeoutException) as error:
            raise ModelError("model_timeout", "The local embedding model timed out.", 504) from error
        except httpx.HTTPError as error:
            raise ModelError("ollama_unavailable", "Local Ollama could not compute document embeddings.") from error
        except (ValueError, TypeError) as error:
            raise ModelError("invalid_model_response", "Ollama returned an invalid embedding response.", 502) from error

    async def chat(self, messages):
        settings = self.settings.generation_settings
        try:
            # A total deadline also bounds model discovery and slow response bodies.
            async with asyncio.timeout(self.settings.ollama_timeout_seconds):
                model = await self.installed_model()
                payload = {key: value for key, value in settings.items() if key != "timeout_seconds"}
                payload.update(model=model["name"], messages=messages)
                response = await self.client.post("/api/chat", json=payload)
                if response.status_code == 404:
                    raise ModelError("model_missing", "The configured model is no longer available.")
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    raise ValueError("Expected response object")
                message = data.get("message")
                if (data.get("error") or data.get("done") is not True
                        or data.get("model") != model["name"] or not isinstance(message, dict)
                        or message.get("role") != "assistant" or message.get("tool_calls")
                        or not isinstance(message.get("content"), str) or not message["content"].strip()):
                    raise ValueError("Incomplete or invalid model response")
                # Never substitute thinking, transport metadata, or a canned answer.
                return message["content"], model, {
                    key: data.get(key) for key in ("eval_count", "prompt_eval_count", "done_reason")
                }
        except (TimeoutError, httpx.TimeoutException) as error:
            raise ModelError("model_timeout", "The local model timed out. No answer is available.", 504) from error
        except httpx.HTTPError as error:
            raise ModelError("ollama_unavailable", "Local Ollama could not complete the request. No answer is available.") from error
        except (ValueError, TypeError) as error:
            raise ModelError("invalid_model_response", "The model did not return a usable answer. Please retry.", 502) from error
