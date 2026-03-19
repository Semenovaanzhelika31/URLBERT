import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import re

class URLBERTAnalyzer:
    def __init__(self, model_name="CrabInHoney/urlbert-tiny-v3-malicious-url-classifier"):
        """Инициализация анализатора"""
        print("Загрузка модели...")
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_name)
        self.model.eval()
        print("Модель загружена!")
        
        # Метки классов
        self.labels = ["безопасный", "дефейс", "вредоносный", "фишинг"]
        
        # Доверенные домены (всегда безопасны)
        self.trusted = [
            'google.com', 'github.com', 'python.org', 'facebook.com',
            'microsoft.com', 'wikipedia.org', 'youtube.com', 'amazon.com',
            'apple.com', 'vk.com', 'yandex.ru', 'mail.ru'
        ]
    
    def get_domain(self, url):
        """Извлечение домена"""
        match = re.search(r'(?:https?://)?(?:www\.)?([^/]+)', url)
        return match.group(1) if match else url
    
    def is_trusted(self, url):
        """Проверка доверенного домена"""
        domain = self.get_domain(url)
        return any(d in domain for d in self.trusted)
    
    def analyze(self, url):
        """Анализ URL"""
        # Если домен доверенный - сразу безопасно
        if self.is_trusted(url):
            return {
                'url': url,
                'статус': '✅ БЕЗОПАСНО',
                'причина': 'доверенный домен',
                'уверенность': 1.0
            }
        
        # Анализ моделью
        inputs = self.tokenizer(url, return_tensors="pt", truncation=True, max_length=512)
        
        with torch.no_grad():
            outputs = self.model(**inputs)
            probs = torch.nn.functional.softmax(outputs.logits, dim=-1)[0]
        
        # Результат
        pred = torch.argmax(probs).item()
        conf = probs[pred].item()
        
        # Вердикт
        if pred == 0:
            status = '✅ БЕЗОПАСНО'
        elif pred == 1:
            status = '⚠️ ПОДОЗРИТЕЛЬНО'
        elif pred == 2:
            status = '❌ ОПАСНО (вредоносный)'
        else:
            status = '❌ ОПАСНО (фишинг)'
        
        return {
            'url': url,
            'статус': status,
            'уверенность': conf,
            'детали': {
                self.labels[0]: f"{probs[0].item():.1%}",
                self.labels[1]: f"{probs[1].item():.1%}",
                self.labels[2]: f"{probs[2].item():.1%}",
                self.labels[3]: f"{probs[3].item():.1%}"
            }
        }

# Запуск
if __name__ == "__main__":
    analyzer = URLBERTAnalyzer()
    
    test = [
        "https://google.com",
        "https://github.com",
        "http://paypal-account-verify.com",
        "http://bank-verify.ru",
        "https://yandex.ru"
    ]
    
    print("\n" + "="*50)
    print("АНАЛИЗАТОР URL")
    print("="*50)
    
    for url in test:
        print(f"\nURL: {url}")
        res = analyzer.analyze(url)
        print(f"СТАТУС: {res['статус']}")
        print(f"УВЕРЕННОСТЬ: {res['уверенность']:.1%}")
        if 'детали' in res:
            print("ДЕТАЛИ:")
            for cat, prob in res['детали'].items():
                print(f"  {cat}: {prob}")
# Добавьте в конец файла:
while True:
    url = input("\nВведите URL для проверки (или 'exit'): ")
    if url.lower() == 'exit':
        break
    res = analyzer.analyze(url)
    print(f"СТАТУС: {res['статус']}")
    print(f"УВЕРЕННОСТЬ: {res['уверенность']:.1%}")