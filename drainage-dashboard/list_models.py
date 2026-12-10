import os, json, urllib.request
key = os.environ["GEMINI_API_KEY"]
url = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=100&key=" + key
data = json.load(urllib.request.urlopen(url))
for m in data["models"]:
    if "generateContent" in m.get("supportedGenerationMethods", []):
        print(m["name"].replace("models/", ""))