"""
Smart Drainage Monitoring System - Simulator (long demo version)

Pretends to be the ESP32 and POSTs readings to the server every few seconds.
By default one run takes about 22 minutes, split into four phases:
  1. Normal flow          (about 15% of the time)
  2. Blockage building    (about 35%)  - a material is detected every ~20 s
  3. Blockage holds       (about 30%)  - time to Acknowledge, Start work, Complete
  4. Blockage clearing    (about 20%)  - back to normal

Run:
  python simulate.py                 -> about 22 minutes, random material
  python simulate.py 25              -> about 25 minutes
  python simulate.py 3               -> a quick 3 minute test
  python simulate.py 25 sand         -> 25 minutes, SAND blockage
Materials: PLASTIC, SAND, GRAVEL, ROCK, WOOD, RUBBER, OTHER

Settings (environment variables):
  REGION_KEY    the device key of the region (required)
  SERVER_URL    default is the Render website; for local testing use
                http://localhost:5000
  SIM_INTERVAL  seconds between readings (default 5; keep it under 30,
                because the dashboard marks a sensor offline after about 30 s)
  DURATION_MIN  default length in minutes (default 22)
"""

import json
import os
import random
import sys
import time
import urllib.error
import urllib.request

BASE_URL = os.environ.get(
    "SERVER_URL",
    "https://smart-drainage-blockage-prediction-system.onrender.com",
).rstrip("/")
DATA_URL = BASE_URL + "/api/data"
MATERIAL_URL = BASE_URL + "/api/material"
REGION_KEY = os.environ.get("REGION_KEY", "")
INTERVAL = float(os.environ.get("SIM_INTERVAL", "5"))

MATERIALS = ["PLASTIC", "SAND", "GRAVEL", "ROCK", "WOOD", "RUBBER", "OTHER"]


def post(url, payload):
    """POST JSON to the server and return the reply (or None on error)."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "X-API-Key": REGION_KEY},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        print("    -> HTTP {}: {}".format(e.code, e.read().decode()[:200]))
    except urllib.error.URLError as e:
        print("    -> Cannot reach server: {}".format(e.reason))
    except Exception as e:
        print("    -> Error: {}".format(e))
    return None


def send(payload):
    reply = post(DATA_URL, payload)
    if reply:
        print("    -> status={} location={}".format(
            reply.get("status", "?"), reply.get("location", "")))
    return reply


def send_material(material, confidence, ir_detected):
    reply = post(MATERIAL_URL, {
        "material": material,
        "confidence": confidence,
        "ir_detected": ir_detected,
    })
    if reply is not None:
        print("    -> camera: {} ({:.0%}) object={}".format(
            material, confidence, ir_detected))
    return reply


def noise(std):
    return random.gauss(0, std)


def make_payload(a, b, c, flow, temp):
    return {
        "depth_a": round(a + noise(0.08), 2),
        "depth_b": round(b + noise(0.08), 2),
        "depth_c": round(c + noise(0.08), 2),
        "flow":    round(flow + noise(0.1), 2),
        "temp":    round(temp + noise(0.08), 2),
    }


def parse_args(argv):
    """Read the run length (minutes) and an optional material from the command line."""
    minutes = float(os.environ.get("DURATION_MIN", "22"))
    material = None
    for arg in argv[1:]:
        try:
            minutes = float(arg)
        except ValueError:
            wanted = arg.strip().upper()
            if wanted in MATERIALS:
                material = wanted
            else:
                print("Unknown option '{}'. Use a number of minutes and/or one of: {}".format(
                    arg, ", ".join(MATERIALS)))
                sys.exit(1)
    minutes = max(2.0, min(minutes, 120.0))
    return minutes, material or random.choice(MATERIALS[:6])


def plan(minutes):
    """Number of readings in each of the four phases."""
    total = max(40, int(round(minutes * 60 / INTERVAL)))
    normal = int(total * 0.15)
    build = int(total * 0.35)
    hold = int(total * 0.30)
    clear = total - normal - build - hold
    return normal, build, hold, clear


def main():
    if not REGION_KEY:
        print("ERROR: REGION_KEY is not set.")
        print("       Copy the region's device key from the Admin page, then run:")
        print('         $env:REGION_KEY="<key>"')
        sys.exit(1)

    minutes, material = parse_args(sys.argv)
    n_normal, n_build, n_hold, n_clear = plan(minutes)
    total = n_normal + n_build + n_hold + n_clear
    material_every = max(1, int(round(20 / INTERVAL)))   # about every 20 seconds

    print("=" * 60)
    print("  Smart Drainage Monitoring System - Simulator")
    print("  Server:     {}".format(BASE_URL))
    print("  Region key: {}...".format(REGION_KEY[:6]))
    print("  Material:   {}".format(material))
    print("  Length:     about {:.0f} minutes ({} readings, one every {:g} s)".format(
        total * INTERVAL / 60.0, total, INTERVAL))
    print("  Press Ctrl+C to stop.")
    print("=" * 60)

    a, b, c, flow, temp = 4.0, 4.0, 4.0, 4.0, 27.5
    count = 0

    def step(label):
        nonlocal count
        count += 1
        payload = make_payload(a, b, c, flow, temp)
        print("[{:3d}/{}] {}  A={} B={} C={} flow={}".format(
            count, total, label, payload["depth_a"], payload["depth_b"],
            payload["depth_c"], payload["flow"]))
        send(payload)

    try:
        # --- Phase 1: normal flow --------------------------------------
        print("\n--- Phase 1: normal flow ({} readings) ---".format(n_normal))
        for _ in range(n_normal):
            step("normal  ")
            time.sleep(INTERVAL)

        # --- Phase 2: blockage building between B and C ----------------
        print("\n--- Phase 2: blockage building, material = {} ({} readings) ---".format(
            material, n_build))
        for i in range(n_build):
            frac = (i + 1) / float(n_build)
            b = 4.0 + 6.0 * frac
            a = 4.0 + 1.8 * frac
            c = max(1.0, 4.0 - 2.4 * frac)
            flow = max(0.5, 4.0 - 3.5 * min(1.0, frac * 2.5))
            step("building")
            if i % material_every == 0:
                send_material(material, round(random.uniform(0.80, 0.95), 2), True)
            time.sleep(INTERVAL)

        # --- Phase 3: blockage holds (time to work on the incident) ----
        print("\n--- Phase 3: blockage holds ({} readings) ---".format(n_hold))
        for i in range(n_hold):
            step("holding ")
            if i % material_every == 0:
                send_material(material, round(random.uniform(0.80, 0.95), 2), True)
            time.sleep(INTERVAL)

        # --- Phase 4: blockage clearing ---------------------------------
        print("\n--- Phase 4: blockage clearing ({} readings) ---".format(n_clear))
        send_material("UNKNOWN", 0.2, False)
        sa, sb, sc, sf = a, b, c, flow
        for i in range(n_clear):
            frac = (i + 1) / float(n_clear)
            a = sa + (4.0 - sa) * frac
            b = sb + (4.0 - sb) * frac
            c = sc + (4.0 - sc) * frac
            flow = sf + (4.0 - sf) * frac
            step("clearing")
            time.sleep(INTERVAL)

        print("\nSimulator finished. Check the dashboard for the final state.")
    except KeyboardInterrupt:
        print("\nStopped by you after {} readings.".format(count))


if __name__ == "__main__":
    main()