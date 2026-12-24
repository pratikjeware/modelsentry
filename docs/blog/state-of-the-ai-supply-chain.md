# State of the AI supply chain: 2,000 models and 308 MCP servers scanned

*Pratik Jeware, 24 December 2026*

On 24 December 2026 we scanned 2,000 public Hugging Face models and 308 public MCP servers. We found no
malicious one. We did find one server with what looks like a real vulnerability, and many habits that
would make an attack easy.

Loading a model file can run code: Python's pickle format, which many PyTorch files use, was never meant
for files from strangers. An MCP server is a program that gives an AI assistant new tools. Its descriptions
go straight into the assistant's context, where hidden instructions work like a prompt.

The scans were made with ModelSentry, an open-source scanner. It reads model files without loading them. It
starts MCP servers only in a container without a network. We name no model, server or publisher here.

## Models: one in five still ships pickle files

We drew 2,000 models at random from the 20,000 most downloaded ones.

| Models, going by their file names | Number of 2,000 |
|---|---:|
| With GGUF files | 974 |
| With safetensors files | 843 |
| With pickle-based files | 397 |
| With pickle-based files and no safetensors file | 185 |

Safetensors holds only data, so it cannot run code when it is loaded. But for 185 models, almost one in ten,
there is no safetensors file to choose instead of the pickle.

We scanned 546 pickle-based files from 182 models. Three models had a critical finding, and none of them is
malicious:

- **A test collection for scanners.** Its files are built to trigger tools like ours, and only print a
  sentence, stop the program or open a web page.
- **A false alarm.** Object detection models of the Ultralytics library save a reference to a method through
  `getattr`, a function that attackers also use.
- **A pickle inside a pickle.** The finding is correct, but the inner file is a harmless tensor.

Another 42 models use classes our scanner does not know, most often the training settings of the
Transformers library. These are medium findings, and we did not check them by hand.

## MCP servers: the version is almost never fixed

The README of 230 of the 308 servers tells people to run the server without a version, and never shows how to
fix one. Whoever takes over such a package runs code on every user's machine at the next start.

We drew 250 servers from the official MCP registry and the rest from npm's search.

| Step | Servers |
|---|---:|
| Chosen | 308 |
| Installed without running their code, and source code searched | 301 |
| Started in the sandbox and listed their tools (4,172 tools) | 183 |
| With a high finding | 18 |
| With a critical finding | 0 |

We checked all 18 by hand. None looks malicious:

- In 9, our source code search could not read a file completely. We report that as high, because unchecked is
  not the same as clean.
- In 8, a description mentions a secret, a credentials file or a comment marker for an honest reason.
- One has what looks like a real vulnerability. We reported it privately to the maintainer on 24 December, and
  will not describe it until it is fixed.

The scan also showed us mistakes of our own. Two servers were first reported for sending their environment
over the network, which they do not do. We corrected the rule and scanned them again.

## What this does not show

"No malicious one found" is not "there are none". The scan has clear limits:

- **More than half of the models with pickle-based files were not scanned at all.** 544 files were above our
  limit of 200 MiB, 22 belong to models that need permission, and 1,118 were beyond 20 files per model.
- **The models are popular ones.** Rarely downloaded models, where a malicious file is more likely to go
  unnoticed, are not in the sample.
- **118 servers installed but did not list their tools**, mostly because they need a network or a key. We know
  their source code, not their descriptions.
- **Remote servers and container images were not scanned.**
- **The server sample is less varied than its size suggests.** 34 of the 308 come from one publisher and 17
  from another.
- **Only high and critical findings were checked by hand.** Medium and low ones were not.
- **Our rules know typical English phrases.** Instructions in other words or languages are missed.

## What you can do today

1. Prefer safetensors. If a model has only pickle files, scan them before you load them.
2. Fix the version of every MCP server, for example `npx -y name@1.2.3`, and update it on purpose.
3. Read the full tool descriptions before you connect a server, and look again after an update.
4. If you publish a server, put a version into the install command of your README.

To check your own files:

```bash
uv tool install modelsentry-scanner
modelsentry scan path/to/model.pt
modelsentry mcp audit ~/.claude.json
```

The method and all numbers are in the [evaluation](../evaluation.md#research-sweep), and the tools we used are
described in [Research sweep](../research-sweep.md).
