import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import re

class URLBERTAnalyzer:
    def __init__(self, model_name="CrabInHoney/urlbert-tiny-v3-malicious-url-classifier"):
        print("Загрузка модели...")
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_name)
        self.model.eval()
        print("Модель загружена!")
        
        self.labels = ["безопасный", "дефейс", "вредоносный", "фишинг"]
        self.trusted = [
            'google.com', 'github.com', 'python.org', 'facebook.com',
            'microsoft.com', 'wikipedia.org', 'youtube.com', 'amazon.com',
            'apple.com', 'vk.com', 'yandex.ru', 'mail.ru'
        ]
    
    def get_domain(self, url):
        match = re.search(r'(?:https?://)?(?:www\.)?([^/]+)', url)
        return match.group(1) if match else url
    
    def is_trusted(self, url):
        domain = self.get_domain(url)
        return any(d in domain for d in self.trusted)
    
    def analyze(self, url):
        if self.is_trusted(url):
            return {'статус': 'БЕЗОПАСНО', 'уверенность': 1.0}
        
        inputs = self.tokenizer(url, return_tensors="pt", truncation=True, max_length=512)
        
        with torch.no_grad():
            outputs = self.model(**inputs)
            probs = torch.nn.functional.softmax(outputs.logits, dim=-1)[0]
        
        pred = torch.argmax(probs).item()
        conf = probs[pred].item()
        
        if pred == 0:
            status = 'БЕЗОПАСНО'
        elif pred == 1:
            status = 'ПОДОЗРИТЕЛЬНО'
        elif pred == 2:
            status = 'ОПАСНО (вредоносный)'
        else:
            status = 'ОПАСНО (фишинг)'
        
        return {
            'статус': status,
            'уверенность': conf,
            self.labels[0]: f"{probs[0].item():.1%}",
            self.labels[1]: f"{probs[1].item():.1%}",
            self.labels[2]: f"{probs[2].item():.1%}",
            self.labels[3]: f"{probs[3].item():.1%}"
        }

if __name__ == "__main__":
    analyzer = URLBERTAnalyzer()
    
    while True:
        url = input("\nURL: ").strip()
        if url.lower() in ['exit', 'выход']:
            break
        
        res = analyzer.analyze(url)
        print(f"СТАТУС: {res['статус']}")
        print(f"УВЕРЕННОСТЬ: {res['уверенность']:.1%}")
        if 'безопасный' in res:
            print(f"  безопасный: {res['безопасный']}")
            print(f"  дефейс: {res['дефейс']}")
            print(f"  вредоносный: {res['вредоносный']}")
            print(f"  фишинг: {res['фишинг']}")
