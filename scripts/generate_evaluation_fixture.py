"""Generate reproducible synthetic records and independent scenario labels."""
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

directory = Path(__file__).resolve().parents[1] / "data" / "evaluation"
scenarios = []
events = []

def scenario(title, narrative, truth, records):
    scenario_id = f"EVAL-{len(scenarios)+1:03d}"
    scenarios.append((scenario_id,title,narrative,*truth))
    base = datetime(2026, 2, 1, 9, tzinfo=timezone.utc) + timedelta(days=len(scenarios)-1)
    for i, (offset, user, ip, host, outcome) in enumerate(records, 1):
        events.append((scenario_id,f"{scenario_id}-{i:03d}",(base+timedelta(seconds=offset)).isoformat(),user,ip,host,outcome))

def repeated(n, *, account="svc-backup", ip="192.0.2.10", host="auth-01", start=0, spacing=20):
    return [(start+i*spacing,account,ip,host,"FAILURE") for i in range(n)]

def spread(names,*, ip="198.51.100.20", host="auth-02",start=0,spacing=25):
    return [(start+i*spacing,name,ip,host,"FAILURE") for i,name in enumerate(names)]

def login(offset,account="svc-backup",ip="192.0.2.10",host="auth-01"):
    return (offset,account,ip,host,"SUCCESS")

def main():
    directory.mkdir(parents=True, exist_ok=True)
    scenarios.clear()
    events.clear()
    # Labels describe the stipulated cause of each fabricated scenario rather than
    # a count of failures. No detection result is used to generate a label.
    scenario("Routine sign-ins", "All accounts are their legitimate owners; no malicious activity is stipulated.", (0,0,0),
             [login(0,"alice"),login(35,"bob","192.0.2.11"),login(75,"chris","192.0.2.12")])
    scenario("Corrected typo", "A legitimate user corrects a mistyped password.", (0,0,0),
             repeated(1,account="alice")+[login(30,"alice")])
    scenario("Expired service credential", "A legitimate backup service repeatedly uses its expired credential.", (0,0,0),
             repeated(6))
    scenario("Shared gateway failures", "A legitimate group behind a shared gateway experiences a login-service fault.", (0,0,0),
             spread(["alice","bob","chris","dana","erin","frank"]))
    scenario("Password remembered", "The legitimate owner eventually remembers the correct password.", (0,0,0),
             repeated(5,account="alice")+[login(110,"alice")])
    scenario("Unrelated user mistakes", "Different legitimate users make isolated mistakes from distinct workstations.", (0,0,0),
             [(i*30,name,f"192.0.2.{30+i}","auth-01","FAILURE") for i,name in enumerate(["alice","bob","chris","dana","erin","frank"])])
    scenario("Intermittent service fault", "A legitimate service experiences intermittent authentication errors.", (0,0,0),
             repeated(3,spacing=210)+[login(700)])
    scenario("Busy shift handover", "Several legitimate users sign in during a scheduled shift handover.", (0,0,0),
             [login(i*15,f"operator-{i+1}","192.0.2.20","auth-03") for i in range(8)])
    scenario("Confirmed guessing activity A", "Synthetic ground truth stipulates unauthorized password guessing against one account; no access succeeds.", (1,0,0),
             repeated(6,account="admin",ip="203.0.113.10"))
    scenario("Confirmed guessing activity B", "Synthetic ground truth stipulates repeated unauthorized guesses against a service account.", (1,0,0),
             repeated(5,account="service",ip="203.0.113.11"))
    scenario("Limited guessing observations", "Only a few failed records from a stipulated unauthorized guessing incident are available.", (1,0,0),
             repeated(3,account="admin",ip="203.0.113.12"))
    scenario("Two observed guessing episodes", "Two stipulated unauthorized guessing episodes belong to the same independent scenario.", (1,0,0),
             repeated(6,account="admin",ip="203.0.113.13")+repeated(5,account="admin",ip="203.0.113.13",start=900))
    scenario("Confirmed spraying activity A", "Synthetic ground truth stipulates password spraying against several accounts.", (0,1,0),
             spread(["alice","bob","chris","dana","erin"],ip="203.0.113.20"))
    scenario("Confirmed spraying activity B", "A stipulated unauthorized spraying incident affects several staff identities.", (0,1,0),
             spread(["alice","bob","chris","dana","erin","frank","gina"],ip="203.0.113.21"))
    scenario("Limited spraying observations", "Only a few account failures from a stipulated spraying incident are available.", (0,1,0),
             spread(["alice","bob","chris"],ip="203.0.113.22"))
    scenario("Spraying with repeated records", "Synthetic ground truth stipulates spraying; several accounts have more than one failed record.", (0,1,0),
             spread(["alice","alice","bob","chris","dana","erin","erin"],ip="203.0.113.23"))
    scenario("Confirmed guessing and compromise", "Synthetic ground truth stipulates unauthorized guessing and subsequent unauthorized access.", (1,0,1),
             repeated(5,account="admin",ip="203.0.113.30")+[login(120,"admin","203.0.113.30")])
    scenario("Confirmed compromise without failure history", "An unauthorized successful login is stipulated; no failed authentication records are available.", (0,0,1),
             [login(0,"admin","203.0.113.31")])
    scenario("Guessing followed by legitimate login", "Unauthorized guesses are stipulated, but the subsequent successful login belongs to the account owner behind the same gateway.", (1,0,0),
             repeated(6,account="admin",ip="203.0.113.32")+[login(140,"admin","203.0.113.32")])
    scenario("Confirmed compromise with incomplete context", "Unauthorized guessing and access are stipulated, but the available records do not show a matching sequence from one source.", (1,0,1),
             repeated(6,account="admin",ip="203.0.113.33")+[login(140,"admin","203.0.113.34")])
    scenario("Mixed malicious behavior", "Independent unauthorized guessing and spraying activity are both stipulated in this scenario; no access succeeds.", (1,1,0),
             repeated(6,account="admin",ip="203.0.113.40")+spread(["alice","bob","chris","dana","erin"],ip="203.0.113.41"))
    scenario("Spraying and unauthorized access", "A stipulated spraying incident and unauthorized access occur in the scenario.", (0,1,1),
             spread(["alice","bob","chris","dana","erin"],ip="203.0.113.42")+[login(140,"alice","203.0.113.42","auth-02")])
    scenario("Legitimate shared application errors", "Several legitimate staff accounts encounter a temporary application error.", (0,0,0),
             spread(["alice","bob","chris","dana"]))
    scenario("Confirmed guessing and unauthorized login B", "Synthetic ground truth stipulates repeated guessing followed by unauthorized success.", (1,0,1),
             repeated(6,account="operator",ip="203.0.113.43")+[login(130,"operator","203.0.113.43")])

    with (directory/"scenarios.csv").open("w",encoding="utf-8",newline="") as file:
        writer=csv.writer(file,lineterminator="\n")
        writer.writerow(["scenario_id","title","narrative","password_guessing","password_spraying","account_compromise"])
        writer.writerows(scenarios)
    with (directory/"events.csv").open("w",encoding="utf-8",newline="") as file:
        writer=csv.writer(file,lineterminator="\n")
        writer.writerow(["scenario_id","id","time","user","src_ip","destination_host","result"])
        writer.writerows(events)
    print(len(scenarios),len(events))


if __name__ == "__main__":
    main()
