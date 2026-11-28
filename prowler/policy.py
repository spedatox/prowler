import regex


class Policy:
    def __init__(self, settings, classifier=None):
        self.domain = settings.domain.casefold()
        self.rules = {
            "student": regex.compile(settings.student_rule),
            "personnel": regex.compile(settings.personnel_rule),
        }
        self.ssids = {"student": settings.student_ssid, "personnel": settings.personnel_ssid}
        self.classifier = classifier

    def classify(self, identity):
        local, separator, domain = identity.username.rpartition("@")
        if not separator or domain.casefold() != self.domain or not local or "@" in local:
            return None
        if self.classifier is not None:
            result = self.classifier(identity)
            return result if result in self.ssids else None
        try:
            matches = [name for name, rule in self.rules.items() if rule.fullmatch(local, timeout=0.05)]
        except TimeoutError:
            return None
        return matches[0] if len(matches) == 1 else None

    def evaluate(self, identity, ssid):
        kind = self.classify(identity)
        target = self.ssids.get(kind)
        return kind, target, target is not None and ssid == target
