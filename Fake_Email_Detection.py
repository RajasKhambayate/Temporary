#1===============================================================================================#

####################################################################################################
#Description: This program connects to the Gmail API to scan recent emails for "Fake" or         #
# Phishing characteristics. It uses heuristic analysis to assign a suspicion score based on      #
# sender domains, urgent keywords, and suspicious link patterns.                                 #
#================================================================================================#
#IDE: Visual Studio Code                                                                         #
#================================================================================================#
#Author/Coder: Rajas Khambayate                                                                  #
#Date: 6th April 2025                                                                            #
#Day: Sunday                                                                                     #
####################################################################################################

#1===============================================================================================#






#2===============================================================================================#

import os.path
import base64
import re
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

#2===============================================================================================#






#3================================================================================================#

class GMAIL_AUTHENTICATOR:
    """Class to handle Gmail API Authentication and Service creation"""
    def __init__(self):
        self.SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
        self.pService = None

    def Authenticate(self):
        creds = None
        if os.path.exists('token.json'):
            creds = Credentials.from_authorized_user_file('token.json', self.SCOPES)
        
        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
            else:
                flow = InstalledAppFlow.from_client_secrets_file('credentials.json', self.SCOPES)
                creds = flow.run_local_server(port=0)
            with open('token.json', 'w') as token:
                token.write(creds.to_json())
        
        self.pService = build('gmail', 'v1', credentials=creds)
        return self.pService


class EMAIL_DETECTOR:
    """Class containing the detection logic for fake/phishing emails"""
    def __init__(self):
        self.iTotalScanned = 0
        self.iSuspiciousCount = 0

    def CheckSuspicion(self, gSubject, gSender, gBody):
        """
        CheckSuspicion() Function: Analyzes email components for phishing markers.
        Returns: iScore (Higher means more likely to be fake)
        """
        iScore = 0

        trigger_words = ['urgent', 'suspended', 'verify', 'security alert', 'action required', 'unauthorized']
        if any(word in gSubject.lower() for word in trigger_words):
            iScore += 3

        suspicious_domains = ['-support.com', 'verify-', 'login-', '.net', 'bit.ly']
        if any(domain in gSender.lower() for domain in suspicious_domains):
            iScore += 5

        if ("http" in gBody or "href" in gBody) and iScore >= 3:
            iScore += 2

        return iScore

    def DisplayResult(self, gSubject, gSender, iScore):
        if iScore >= 5:
            print(f"[!] WARNING: FAKE EMAIL DETECTED (Score: {iScore})")
            print(f"    From   : {gSender}")
            print(f"    Subject: {gSubject}\n")
            self.iSuspiciousCount += 1
        else:
            print(f"[✓] Safe: {gSubject[:40]}...")

#3===============================================================================================#






#4===============================================================================================#

def main():
    print("="*100)
    print("Welcome to Rajas's Application for Gmail Fake-Email Detection")
    print("="*100)

    auth = GMAIL_AUTHENTICATOR()
    detector = EMAIL_DETECTOR()
    
    try:
        service = auth.Authenticate()
    except Exception as e:
        print(f"Error during Authentication: {e}")
        return

    while True:
        print("\n" + "="*50)
        print("1. Scan Recent Emails\n2. View Detection Stats\n3. Terminate")
        choice = input("Enter your choice: ")

        if choice == '1':
            iLimit = int(input("Enter number of emails to scan (e.g. 10): "))
            print(f"\nScanning {iLimit} messages...\n")
            
            results = service.users().messages().list(userId='me', maxResults=iLimit).execute()
            messages = results.get('messages', [])

            for msg in messages:
                m_id = msg['id']
                m_data = service.users().messages().get(userId='me', id=m_id).execute()
                
                headers = m_data.get('payload').get('headers')
                gSubject