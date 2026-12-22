"""Put security terms into plain words.

Vulnerability records are written for specialists. The functions here turn their codes into
sentences that someone new to security can act on.
"""

from weakestlink.models import PackageUsage, RankedFinding, Usage
from weakestlink.rank import SEVERITY_BANDS

RATINGS = ("Low", "Medium", "High", "Critical")

# The kinds of mistake behind most flaws, by CWE id. CWE is a public catalog of software mistakes.
WEAKNESSES = {
    "CWE-20": "The code trusts input without checking it properly.",
    "CWE-22": "Path traversal: a crafted file name reaches files outside the intended folder.",
    "CWE-74": "Injection: input is treated as instructions instead of as plain data.",
    "CWE-77": "Command injection: input can become a command that the computer runs.",
    "CWE-78": "Command injection: input can become a command that the computer runs.",
    "CWE-79": "Cross-site scripting: an attacker's code can run in another person's browser.",
    "CWE-89": "SQL injection: input can change what a database query does.",
    "CWE-93": "CRLF injection: hidden line breaks add extra headers or requests.",
    "CWE-94": "Code injection: input can become code that the program runs.",
    "CWE-113": "Header injection: hidden line breaks add extra headers to a web message.",
    "CWE-125": "The code reads memory that it shouldn't.",
    "CWE-190": "A number grows too large to store and turns into a wrong one.",
    "CWE-200": "Information reaches people who shouldn't see it.",
    "CWE-287": "The check of who someone is can be avoided.",
    "CWE-295": "A website's identity isn't checked properly, so an impostor can pose as it.",
    "CWE-352": "Another website can make a logged-in user's browser send requests.",
    "CWE-377": "A temporary file can be read or replaced by someone else on the computer.",
    "CWE-400": "A small input makes the program do a huge amount of work.",
    "CWE-409": "A small compressed file expands until the computer runs out of memory.",
    "CWE-444": "Two servers disagree about where a web request ends, which lets one be hidden.",
    "CWE-502": "Loading saved data from an attacker can run code.",
    "CWE-522": "Passwords or keys aren't protected well enough.",
    "CWE-601": "A link that looks safe can lead to an attacker's website.",
    "CWE-611": "Reading an XML file can reveal other files on the computer.",
    "CWE-693": "A safety barrier can be avoided.",
    "CWE-770": "Nothing limits how much memory or time a request can use.",
    "CWE-787": "The code writes to memory that it shouldn't, which can let an attacker take over.",
    "CWE-918": "An attacker can make the server send requests to places only it can reach.",
    "CWE-1333": "A crafted text makes a search pattern take extremely long.",
}


def rating(score: float) -> str:
    """Name a CVSS score in the way its own standard does."""
    return RATINGS[sum(score >= limit for limit in SEVERITY_BANDS)]


def what_could_happen(item: RankedFinding) -> str:
    """Say how severe a flaw is and what it lets an attacker do."""
    finding = item.finding
    if finding.malicious:
        return "The package itself is an attack. It may steal passwords or take over the computer."
    if finding.severity is None or finding.vector is None:
        text = "Nobody has rated its severity yet."
    else:
        text = f"{rating(finding.severity)}. {explain_vector(finding.vector)}"
    return f"Attackers are already using this. {text}" if item.known_exploited else text


def explain_vector(vector: str) -> str:
    """Describe a CVSS vector such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N."""
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])

    # Version 4 rates the package (V) and the systems around it (S) separately.
    def worst(letter: str) -> str:
        levels = {metrics.get(key, "N") for key in (letter, f"V{letter}", f"S{letter}")}
        return "H" if "H" in levels else "L" if "L" in levels else "N"

    effects = [
        text
        for text in (
            {"H": "read private data", "L": "read some data"}.get(worst("C")),
            {"H": "change data", "L": "change some data"}.get(worst("I")),
            {"H": "crash the program", "L": "slow the program down"}.get(worst("A")),
        )
        if text
    ]
    how = {
        "N": "over a network",
        "A": "from the same local network",
        "L": "if they have access to the computer",
        "P": "if they can touch the computer",
    }[metrics["AV"]]
    if metrics["AV"] in "NA":
        how += ", without logging in" if metrics["PR"] == "N" else ", using an account"
    obstacles = []
    if metrics["UI"] != "N":
        obstacles.append("a user's help")
    if metrics["AC"] == "H" or metrics.get("AT") == "P":
        obstacles.append("the right conditions")
    needs = f" They would also need {join(obstacles)}." if obstacles else ""
    return f"An attacker could {join(effects, 'or') or 'misuse it'} {how}.{needs}"


def describe_usage(usage: PackageUsage) -> str:
    """Say how the project uses a package."""
    return {
        Usage.IMPORTED: f"your code imports it in {usage.where}",
        Usage.COMMAND: "your project lists it and it runs as a command",
        Usage.THROUGH: f"your code uses it through {usage.where}",
        Usage.UNCLEAR: "it's unclear whether your code uses it",
        Usage.TESTS: f"only your tests use it, in {usage.where}",
        Usage.UNUSED: "your code doesn't seem to use it",
    }[usage.usage]


def reasons(item: RankedFinding) -> list[str]:
    """Explain a finding's position with the facts that the ranking looks at."""
    attacks = {
        True: "known to be used in attacks",
        False: "no known attacks",
        None: "known attacks not checked",
    }[item.known_exploited]
    if item.likelihood is None:
        likelihood = "chance of attack unknown"
    else:
        likelihood = f"{percent(item.likelihood)} chance of attack within 30 days"
    severity = item.finding.severity
    rated = "severity unknown" if severity is None else f"{rating(severity).lower()} severity"
    return [attacks, likelihood, describe_usage(item.usage), rated]


def sentence(text: str) -> str:
    return f"{text[0].upper()}{text[1:]}."


def short_python(version: str) -> str:
    """Shorten 3.12.4 to 3.12, which is what decides whether a package works."""
    return ".".join(version.split(".")[:2])


def percent(share: float) -> str:
    return "under 0.1%" if share < 0.001 else f"{share:.2%}"


def count(number: int, one: str, many: str | None = None) -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def join(items: list[str] | tuple[str, ...], word: str = "and") -> str:
    if len(items) < 2:
        return "".join(items)
    return f"{', '.join(items[:-1])} {word} {items[-1]}"


def printable(text: str) -> str:
    """Drop control characters, so text from outside can't alter the terminal."""
    return "".join(character for character in text if character.isprintable())
