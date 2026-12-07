
from threat_intelligence import check_google_safe_browsing

test_url = "https://testsafebrowsing.appspot.com/"

result = check_google_safe_browsing(test_url)

print("\nNETSECURE GOOGLE THREAT INTELLIGENCE")
print("-----------------------------------")
print("Available:", result["available"])
print("Unsafe:", result["is_unsafe"])
print("Threats:", result["threats"])
print("Message:", result["message"])
