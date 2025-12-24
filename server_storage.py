import os, json, threading

io_lock = threading.Lock()

def safe_load_json(path, default):
    if not os.path.exists(path):
        with open(path, "w") as f:
            json.dump(default, f, indent=4)
        return default
    with open(path, "r") as f:
        try: return json.load(f)
        except: return default

def safe_save_json(path, data):
    with io_lock:
        with open(path, "w") as f:
            json.dump(data, f, indent=4)