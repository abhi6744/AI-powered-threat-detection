import pandas as pd

df = pd.read_csv("pcap_input/packets1_ip.csv")

df = df.fillna(0)

df.to_csv("artifacts/packets1_clean.csv", index=False)

print("packets1_clean.csv created")
