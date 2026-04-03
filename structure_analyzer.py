from urllib.parse import urlsplit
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
    
if __name__ == "__main__":
    k = Structure('https://google.com')
    print(k.suspicious_TLD())

            
