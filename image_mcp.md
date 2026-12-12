# Adding Image & Vision Processing to Claude Code with DeepSeek (via MCP)

## Overview

When using **Claude Code** with **DeepSeek** (such as DeepSeek-V3 or DeepSeek-R1) or other text-only LLMs, the model cannot directly ingest raw image tokens or binary image files.

To give Claude Code the ability to "see" and process images (screenshots, architecture diagrams, UI mockups, error messages), you can deploy a **Vision MCP (Model Context Protocol) Server**. 

```
┌─────────────────────────────────────────────────────────┐
│                      Claude Code                        │
│                 (DeepSeek - Text Only)                  │
└───────────────────────────┬─────────────────────────────┘
                            │ 1. Invokes tool `analyze_image(path, prompt)`
                            ▼
┌─────────────────────────────────────────────────────────┐
│                    Vision MCP Server                    │
│             (FastMCP Python / Node Server)              │
└───────────────┬─────────────────────────┬───────────────┘
                │                         │
     (Cloud Option)             (Local Option)
                ▼                         ▼
┌───────────────────────────┐ ┌───────────────────────────┐
│  Gemini 2.0 Flash / OpenAI│ │  Local Ollama (Qwen2-VL)  │
└───────────────┬───────────┘ └───────────┬───────────────┘
                │ 2. Extracted visual text│
                └───────────┬─────────────┘
                            ▼
┌─────────────────────────────────────────────────────────┐
│          Returned Text / Code Context to DeepSeek       │
└─────────────────────────────────────────────────────────┘
```

---

## Option 1: FastMCP with Google Gemini 2.0 Flash (Recommended)

Google Gemini 2.0 Flash offers fast multimodal processing with a generous free tier.

### 1. Prerequisites & Dependencies

```bash
pip install fastmcp google-genai pillow
```

### 2. Server Code (`vision_mcp.py`)

Create a file `~/.config/mcp/vision_mcp.py`:

```python
#!/usr/bin/env python3
import os
from fastmcp import FastMCP
from PIL import Image
from google import genai

mcp = FastMCP("Vision Processing Server")

# Initialize Gemini Client (reads GEMINI_API_KEY from environment)
client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))

@mcp.tool()
def analyze_image(image_path: str, prompt: str = "Analyze this image in detail, extract all visible text, UI elements, and code.") -> str:
    """
    Analyzes, describes, or performs OCR on a local image file.
    Use this tool whenever you need to inspect an image, screenshot, or diagram.
    """
    expanded_path = os.path.expanduser(image_path)
    if not os.path.exists(expanded_path):
        return f"Error: File not found at '{expanded_path}'"

    try:
        img = Image.open(expanded_path)
        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=[img, prompt]
        )
        return response.text
    except Exception as e:
        return f"Error processing image: {str(e)}"

if __name__ == "__main__":
    mcp.run()
```

### 3. Register with Claude Code

```bash
claude mcp add vision -e GEMINI_API_KEY="your_api_key_here" -- python ~/.config/mcp/vision_mcp.py
```

---

## Option 2: 100% Local Vision with Ollama (Qwen2.5-VL / LLaVA)

If you require offline execution or private data handling:

### 1. Install Ollama & Pull a Vision Model

```bash
ollama pull qwen2.5-vl
pip install fastmcp ollama
```

### 2. Server Code (`local_vision_mcp.py`)

Create `~/.config/mcp/local_vision_mcp.py`:

```python
#!/usr/bin/env python3
import os
from fastmcp import FastMCP
import ollama

mcp = FastMCP("Local Ollama Vision Server")

@mcp.tool()
def analyze_image(image_path: str, prompt: str = "Analyze this image and describe all text, UI components, and structure.") -> str:
    """Analyzes a local image file using a local Ollama vision model."""
    expanded_path = os.path.expanduser(image_path)
    if not os.path.exists(expanded_path):
        return f"Error: Image not found at '{expanded_path}'"

    try:
        res = ollama.chat(
            model="qwen2.5-vl",
            messages=[{
                "role": "user",
                "content": prompt,
                "images": [expanded_path]
            }]
        )
        return res["message"]["content"]
    except Exception as e:
        return f"Error analyzing image with Ollama: {str(e)}"

if __name__ == "__main__":
    mcp.run()
```

### 3. Register with Claude Code

```bash
claude mcp add local-vision -- python ~/.config/mcp/local_vision_mcp.py
```

---

## Option 3: OpenAI / OpenRouter (GPT-4o)

If you already use an OpenAI or OpenRouter API key:

### 1. Dependencies

```bash
pip install fastmcp openai
```

### 2. Server Code (`openai_vision_mcp.py`)

```python
#!/usr/bin/env python3
import os
import base64
from fastmcp import FastMCP
from openai import OpenAI

mcp = FastMCP("OpenAI Vision Server")
client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))

def encode_image(image_path: str) -> str:
    with open(image_path, "rb") as image_file:
        return base64.b64encode(image_file.read()).decode("utf-8")

@mcp.tool()
def analyze_image(image_path: str, prompt: str = "Analyze this image in detail.") -> str:
    """Analyzes an image using GPT-4o vision."""
    expanded_path = os.path.expanduser(image_path)
    if not os.path.exists(expanded_path):
        return f"Error: File not found at '{expanded_path}'"

    try:
        base64_image = encode_image(expanded_path)
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=[
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {"url": f"data:image/jpeg;base64,{base64_image}"},
                        },
                    ],
                }
            ],
            max_tokens=1000,
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"Error: {str(e)}"

if __name__ == "__main__":
    mcp.run()
```

### 3. Register with Claude Code

```bash
claude mcp add openai-vision -e OPENAI_API_KEY="your_api_key" -- python ~/.config/mcp/openai_vision_mcp.py
```

---

## Verifying the Setup

1. Check active MCP servers in Claude Code:
   ```bash
   claude mcp list
   ```
2. Start Claude Code with DeepSeek.
3. Prompt Claude Code:
   > *"Look at `./assets/error_screenshot.png` and tell me what error code is shown."*

DeepSeek will automatically call `analyze_image`, receive the visual description/OCR text, and continue solving your task.
