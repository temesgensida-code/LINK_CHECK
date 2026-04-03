# import whois
# w = whois.whois('google.com')
# expiration = w.expiration_date
# text_data = w.text
# creation = w.creation_date
# print(f"the link is created at: {creation[0]}")

import whois
from colorama import Fore, Style
class HowOld:
    def __init__(self, url):
        self.url = url

    def age(self):
        w = whois.whois(self.url)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        return f"created at: {creation}"
    
if __name__ == "__main__":
    k = HowOld('https://google.com')
    print(Fore.YELLOW + k.age())
