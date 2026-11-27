import tkinter as tk
from tkinter import ttk, messagebox
import re
from urllib.parse import urlparse


# ============================================================
# SCAM DETECTOR
# ============================================================

class ScamDetector:

    def __init__(self):
        # Words and phrases commonly associated with scams.
        self.scam_keywords = {
            "urgent": 8,
            "immediately": 8,
            "urgent action": 10,
            "act now": 10,
            "final warning": 10,
            "account suspended": 12,
            "account will be closed": 12,
            "verify your account": 10,
            "verify your identity": 10,
            "click here": 7,
            "click the link": 7,
            "claim your prize": 12,
            "you have won": 12,
            "winner": 8,
            "congratulations": 5,
            "limited time": 6,
            "payment required": 10,
            "send money": 12,
            "transfer money": 12,
            "gift card": 12,
            "bank account": 8,
            "credit card": 8,
            "password": 8,
            "pin": 8,
            "verification code": 10,
            "security code": 10,
            "refund": 7,
            "tax refund": 10,
            "inheritance": 10,
            "investment opportunity": 10,
            "guaranteed profit": 12,
            "crypto": 6,
            "bitcoin": 6,
        }

        # Phrases that can indicate requests for sensitive information.
        self.sensitive_phrases = [
            "password",
            "passcode",
            "pin number",
            "bank details",
            "bank account",
            "credit card",
            "debit card",
            "security code",
            "verification code",
            "one time password",
            "otp",
            "social security",
            "personal information",
        ]

        # Words commonly used to create fear or pressure.
        self.pressure_words = [
            "immediately",
            "urgent",
            "now",
            "today",
            "within 24 hours",
            "last chance",
            "final warning",
            "act now",
            "don't ignore",
            "do not ignore",
        ]

    # --------------------------------------------------------
    # Extract URLs
    # --------------------------------------------------------

    def extract_urls(self, text):
        pattern = r'https?://[^\s]+|www\.[^\s]+'
        return re.findall(pattern, text, re.IGNORECASE)

    # --------------------------------------------------------
    # Analyse URLs
    # --------------------------------------------------------

    def analyse_url(self, url):
        score = 0
        warnings = []

        clean_url = url.rstrip(".,!?;:)")

        if clean_url.startswith("www."):
            parsed = urlparse("http://" + clean_url)
        else:
            parsed = urlparse(clean_url)

        domain = parsed.netloc.lower()

        # HTTP rather than HTTPS
        if parsed.scheme == "http":
            score += 8
            warnings.append(f"URL does not use HTTPS: {clean_url}")

        # IP address instead of a normal domain
        ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"

        if re.match(ip_pattern, domain):
            score += 15
            warnings.append(f"URL uses an IP address instead of a domain: {domain}")

        # Excessively long URL
        if len(clean_url) > 100:
            score += 8
            warnings.append("URL is unusually long.")

        # Too many subdomains
        if domain.count(".") >= 3:
            score += 7
            warnings.append(f"URL contains many subdomains: {domain}")

        # Suspicious URL characters
        if "@" in clean_url:
            score += 12
            warnings.append("URL contains '@', which can be used to disguise the destination.")

        # Common URL shortening services
        shortening_services = [
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "goo.gl",
            "is.gd",
            "ow.ly",
            "buff.ly",
        ]

        for service in shortening_services:
            if service in domain:
                score += 8
                warnings.append(f"URL uses a URL shortening service: {service}")

        # Punycode domains
        if "xn--" in domain:
            score += 12
            warnings.append("URL contains a punycode domain, which can sometimes be used for impersonation.")

        # Suspicious words in domain
        suspicious_domain_words = [
            "login",
            "verify",
            "secure",
            "account",
            "update",
            "confirm",
            "payment",
            "wallet",
            "bonus",
            "free",
            "prize",
        ]

        found_domain_words = []

        for word in suspicious_domain_words:
            if word in domain:
                found_domain_words.append(word)

        if found_domain_words:
            score += 5
            warnings.append(
                "URL contains potentially suspicious terms: "
                + ", ".join(found_domain_words)
            )

        return score, warnings

    # --------------------------------------------------------
    # Analyse message
    # --------------------------------------------------------

    def analyse_message(self, text):

        text_lower = text.lower()

        score = 0
        warnings = []

        # ----------------------------------------------------
        # Scam keywords
        # ----------------------------------------------------

        for phrase, points in self.scam_keywords.items():

            if phrase in text_lower:
                score += points
                warnings.append(
                    f"Suspicious phrase detected: '{phrase}' (+{points})"
                )

        # ----------------------------------------------------
        # Sensitive information
        # ----------------------------------------------------

        sensitive_found = []

        for phrase in self.sensitive_phrases:
            if phrase in text_lower:
                sensitive_found.append(phrase)

        if sensitive_found:
            score += min(len(sensitive_found) * 8, 25)

            warnings.append(
                "Message requests or mentions sensitive information: "
                + ", ".join(sensitive_found)
            )

        # ----------------------------------------------------
        # Pressure / urgency
        # ----------------------------------------------------

        pressure_found = []

        for word in self.pressure_words:
            if word in text_lower:
                pressure_found.append(word)

        if pressure_found:
            score += min(len(pressure_found) * 5, 20)

            warnings.append(
                "Pressure or urgency detected: "
                + ", ".join(pressure_found)
            )

        # ----------------------------------------------------
        # Excessive exclamation marks
        # ----------------------------------------------------

        exclamation_count = text.count("!")

        if exclamation_count >= 3:
            score += 5
            warnings.append(
                f"Message contains {exclamation_count} exclamation marks."
            )

        # ----------------------------------------------------
        # Money symbols
        # ----------------------------------------------------

        money_symbols = re.findall(r"[€$£]\s?\d+", text)

        if money_symbols:
            score += 7
            warnings.append(
                "Message contains financial amounts: "
                + ", ".join(money_symbols)
            )

        # ----------------------------------------------------
        # Email address analysis
        # ----------------------------------------------------

        emails = re.findall(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            text
        )

        if emails:
            warnings.append(
                "Email address detected: " + ", ".join(emails)
            )

            # Look for obviously unusual free email domains
            suspicious_email_domains = [
                "mailinator.com",
                "tempmail.com",
                "10minutemail.com",
            ]

            for email in emails:
                domain = email.split("@")[-1].lower()

                if domain in suspicious_email_domains:
                    score += 12
                    warnings.append(
                        f"Temporary/disposable email domain detected: {domain}"
                    )

        # ----------------------------------------------------
        # URL analysis
        # ----------------------------------------------------

        urls = self.extract_urls(text)

        for url in urls:
            url_score, url_warnings = self.analyse_url(url)

            score += url_score
            warnings.extend(url_warnings)

        # ----------------------------------------------------
        # Excessive capital letters
        # ----------------------------------------------------

        letters = [char for char in text if char.isalpha()]

        if len(letters) > 20:

            uppercase_letters = [
                char for char in letters if char.isupper()
            ]

            uppercase_ratio = len(uppercase_letters) / len(letters)

            if uppercase_ratio > 0.5:
                score += 5
                warnings.append(
                    "Message contains an unusually high amount of capital letters."
                )

        # ----------------------------------------------------
        # Limit score to 100
        # ----------------------------------------------------

        score = min(score, 100)

        # ----------------------------------------------------
        # Risk level
        # ----------------------------------------------------

        if score >= 70:
            risk = "VERY HIGH RISK"
            recommendation = (
                "Do not click links, send money, or provide personal information."
            )

        elif score >= 45:
            risk = "HIGH RISK"
            recommendation = (
                "Treat this message with caution and independently verify the sender."
            )

        elif score >= 20:
            risk = "MEDIUM RISK"
            recommendation = (
                "There are some suspicious characteristics. Verify the message before acting."
            )

        else:
            risk = "LOW RISK"
            recommendation = (
                "No major scam indicators were detected, but remain cautious."
            )

        return score, risk, warnings, recommendation


# ============================================================
# GRAPHICAL USER INTERFACE
# ============================================================

class ScamDetectorApp:

    def __init__(self, root):

        self.root = root
        self.root.title("Python Scam Detector")
        self.root.geometry("900x700")
        self.root.minsize(750, 600)

        self.detector = ScamDetector()

        self.create_interface()

    # --------------------------------------------------------
    # Create GUI
    # --------------------------------------------------------

    def create_interface(self):

        # Title
        title = tk.Label(
            self.root,
            text="Python Scam Detector",
            font=("Arial", 24, "bold")
        )

        title.pack(pady=(20, 5))

        subtitle = tk.Label(
            self.root,
            text="Paste an email, SMS, website message or other text below.",
            font=("Arial", 11)
        )

        subtitle.pack(pady=(0, 15))

        # Input label
        input_label = tk.Label(
            self.root,
            text="Message to analyse:",
            font=("Arial", 12, "bold")
        )

        input_label.pack(anchor="w", padx=30)

        # Text input
        self.input_text = tk.Text(
            self.root,
            height=12,
            width=90,
            wrap=tk.WORD,
            font=("Arial", 11)
        )

        self.input_text.pack(
            padx=30,
            pady=8,
            fill=tk.BOTH,
            expand=False
        )

        # Buttons
        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=10)

        analyse_button = tk.Button(
            button_frame,
            text="Analyse Message",
            font=("Arial", 12, "bold"),
            command=self.analyse
        )

        analyse_button.pack(side=tk.LEFT, padx=5)

        clear_button = tk.Button(
            button_frame,
            text="Clear",
            font=("Arial", 12),
            command=self.clear
        )

        clear_button.pack(side=tk.LEFT, padx=5)

        example_button = tk.Button(
            button_frame,
            text="Load Example",
            font=("Arial", 12),
            command=self.load_example
        )

        example_button.pack(side=tk.LEFT, padx=5)

        # Result section
        result_label = tk.Label(
            self.root,
            text="Analysis Result:",
            font=("Arial", 12, "bold")
        )

        result_label.pack(anchor="w", padx=30, pady=(10, 5))

        self.result_text = tk.Text(
            self.root,
            height=15,
            width=90,
            wrap=tk.WORD,
            font=("Arial", 11),
            state=tk.DISABLED
        )

        self.result_text.pack(
            padx=30,
            pady=(0, 20),
            fill=tk.BOTH,
            expand=True
        )

    # --------------------------------------------------------
    # Analyse button
    # --------------------------------------------------------

    def analyse(self):

        text = self.input_text.get("1.0", tk.END).strip()

        if not text:

            messagebox.showwarning(
                "No Message",
                "Please enter a message to analyse."
            )

            return

        score, risk, warnings, recommendation = (
            self.detector.analyse_message(text)
        )

        self.result_text.config(state=tk.NORMAL)

        self.result_text.delete(
            "1.0",
            tk.END
        )

        # Header
        self.result_text.insert(
            tk.END,
            "SCAM DETECTION RESULT\n",
            "header"
        )

        self.result_text.insert(
            tk.END,
            "======================\n\n"
        )

        self.result_text.insert(
            tk.END,
            f"Risk Score: {score}/100\n",
            "score"
        )

        self.result_text.insert(
            tk.END,
            f"Risk Level: {risk}\n\n",
            "risk"
        )

        self.result_text.insert(
            tk.END,
            "Detected Warning Signs:\n",
            "subheader"
        )

        if warnings:

            # Remove duplicates while preserving order
            unique_warnings = list(dict.fromkeys(warnings))

            for warning in unique_warnings:
                self.result_text.insert(
                    tk.END,
                    f"• {warning}\n"
                )

        else:

            self.result_text.insert(
                tk.END,
                "• No significant warning signs were detected.\n"
            )

        self.result_text.insert(
            tk.END,
            "\nRecommendation:\n",
            "subheader"
        )

        self.result_text.insert(
            tk.END,
            recommendation + "\n\n"
        )

        self.result_text.insert(
            tk.END,
            "IMPORTANT:\n",
            "subheader"
        )

        self.result_text.insert(
            tk.END,
            "This tool provides a risk assessment and cannot "
            "guarantee that a message is legitimate or fraudulent. "
            "When in doubt, independently contact the organisation "
            "using an official website or phone number."
        )

        self.result_text.tag_config(
            "header",
            font=("Arial", 14, "bold")
        )

        self.result_text.tag_config(
            "score",
            font=("Arial", 13, "bold")
        )

        self.result_text.tag_config(
            "risk",
            font=("Arial", 13, "bold")
        )

        self.result_text.tag_config(
            "subheader",
            font=("Arial", 11, "bold")
        )

        self.result_text.config(state=tk.DISABLED)

    # --------------------------------------------------------
    # Clear
    # --------------------------------------------------------

    def clear(self):

        self.input_text.delete(
            "1.0",
            tk.END
        )

        self.result_text.config(
            state=tk.NORMAL
        )

        self.result_text.delete(
            "1.0",
            tk.END
        )

        self.result_text.config(
            state=tk.DISABLED
        )

    # --------------------------------------------------------
    # Example message
    # --------------------------------------------------------

    def load_example(self):

        example = (
            "URGENT! Your bank account has been suspended. "
            "You must verify your account immediately within 24 hours "
            "or your account will be closed. "
            "Click here to verify your account: "
            "http://secure-bank-login.example.com/verify "
            "Please enter your password, PIN and verification code."
        )

        self.input_text.delete(
            "1.0",
            tk.END
        )

        self.input_text.insert(
            tk.END,
            example
        )


# ============================================================
# RUN APPLICATION
# ============================================================

if __name__ == "__main__":

    root = tk.Tk()

    app = ScamDetectorApp(root)

    root.mainloop()