# KURV-BK Mesh Control

A local web UI and JSON API for a KURV-BK Bluetooth Mesh lamp. The app keeps a persistent Bluetooth Mesh Proxy connection so browser and CLI controls remain responsive.

![LED control app](assets/led-control-app.png)

## Requirements

- Linux host with Bluetooth access
- Python 3.11+
- A provisioned KURV-BK lamp

Install dependencies:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Configure the local lamp

The application expects a `mesh.json` file in the project root. It contains Bluetooth Mesh keys and device information and is deliberately excluded from Git.

Provision the lamp locally to create it:

```bash
.venv/bin/python provision.py
```

Never commit or share `mesh.json`.

## Run the web UI

```bash
.venv/bin/python web.py --host 0.0.0.0 --port 8765
```

Then visit `http://<host-on-your-LAN>:8765` from a browser. The UI offers on/off controls, brightness presets, and a dimmer.

## Local CLI

With the web service running:

```bash
.venv/bin/python cli.py status
.venv/bin/python cli.py on
.venv/bin/python cli.py brightness 25
.venv/bin/python cli.py off
```

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
