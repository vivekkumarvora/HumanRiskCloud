from collections import defaultdict

# simple baseline storage
user_baselines = defaultdict(dict)


def update_baseline(user, location):

    if "locations" not in user_baselines[user]:
        user_baselines[user]["locations"] = set()

    user_baselines[user]["locations"].add(location)


def check_location_anomaly(user, location):

    known_locations = user_baselines[user].get("locations", set())

    if location not in known_locations and len(known_locations) > 0:
        return True

    return False