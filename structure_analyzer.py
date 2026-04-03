from urllib.parse import urlparse, urlsplit
import ipaddress
class Structure:
    def __init__(self,url):
        self.url=url
    def suspicious_TLD(self):
        threats = {"phishing":[".top",".xyz",".shop",".online",".info"],
                     "country":[".ru",".cn",".tk",".es",".cc"],
                     "shady":[".xin",".bond",".vip",".icu",".mobi",".mov",".zip"]}
        
        pick = urlsplit(self.url)
        hostname = pick.hostname
        if not hostname:
            return "the url has no hostname"
        suspicion = []
        for key in threats:
            for i in threats[key]:
                tld = '.' + hostname.split('.')[-1]
                if tld in threats[key]:
                    suspicion.append(i)
        if suspicion:
            return f"suspecios TLD's such as {','.join(suspicion)}"
        return "no suspicious TLD's found"
    
    def ip_based_url(self):
        try:
            hostname = urlparse(self.url).hostname
            if not hostname:
                return False,
            ipaddress.ip_address(hostname)
            return True
        except ValueError:
            return False
    
if __name__ == "__main__":
    k = Structure('http://192.168.1.1/admin')
    print(k.suspicious_TLD())
    print(k.ip_based_url())
