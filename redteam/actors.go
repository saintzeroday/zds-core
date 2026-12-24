package redteam

// ThreatActor represents a known threat actor with their ATT&CK technique mappings.
type ThreatActor struct {
	Name         string   `json:"name"`
	Aliases      []string `json:"aliases"`
	Attribution  string   `json:"attribution"`
	Motivation   string   `json:"motivation"`
	TechniqueIDs []string `json:"technique_ids"`
	Description  string   `json:"description"`
}

// DefaultActors returns 10 well-known threat actors with comprehensive ATT&CK mappings.
func DefaultActors() []ThreatActor {
	return []ThreatActor{
		{
			Name:        "APT28",
			Aliases:     []string{"Fancy Bear", "Sofacy", "Strontium"},
			Attribution: "Russia/GRU",
			Motivation:  "espionage",
			TechniqueIDs: []string{
				"T1566", "T1566.001", "T1059.001", "T1003", "T1003.001",
				"T1003.006", "T1558.003", "T1078", "T1071.001", "T1021.002",
				"T1047", "T1070.001", "T1027",
			},
			Description: "Russian GRU military intelligence unit conducting cyber espionage against government, military, and security organizations worldwide",
		},
		{
			Name:        "APT29",
			Aliases:     []string{"Cozy Bear", "Nobelium", "Midnight Blizzard"},
			Attribution: "Russia/SVR",
			Motivation:  "espionage",
			TechniqueIDs: []string{
				"T1195.002", "T1078", "T1003.006", "T1558.001", "T1071.001",
				"T1071.004", "T1059.001", "T1053.005", "T1547.001", "T1562.001",
				"T1027",
			},
			Description: "Russian SVR foreign intelligence service targeting government networks, think tanks, and technology companies for intelligence collection",
		},
		{
			Name:        "Lazarus Group",
			Aliases:     []string{"Hidden Cobra", "Zinc"},
			Attribution: "North Korea/RGB",
			Motivation:  "financial, espionage",
			TechniqueIDs: []string{
				"T1566", "T1566.001", "T1059", "T1059.001", "T1486",
				"T1558.001", "T1105", "T1071.001", "T1027", "T1562.001",
				"T1547.001",
			},
			Description: "North Korean state-sponsored group conducting financially motivated attacks and espionage, including cryptocurrency theft and destructive operations",
		},
		{
			Name:        "Volt Typhoon",
			Aliases:     []string{"Bronze Silhouette"},
			Attribution: "China",
			Motivation:  "pre-positioning",
			TechniqueIDs: []string{
				"T1078", "T1059.001", "T1059.003", "T1218", "T1218.011",
				"T1197", "T1021.006", "T1135", "T1082", "T1071.001",
			},
			Description: "Chinese state-sponsored actor focused on pre-positioning in US critical infrastructure networks using living-off-the-land techniques",
		},
		{
			Name:        "APT41",
			Aliases:     []string{"Double Dragon", "Wicked Panda"},
			Attribution: "China/MSS",
			Motivation:  "espionage, financial",
			TechniqueIDs: []string{
				"T1195.002", "T1574.002", "T1021.003", "T1059.001", "T1053.005",
				"T1547.001", "T1003.001", "T1071.001", "T1027", "T1562.001",
			},
			Description: "Chinese state-sponsored group conducting both espionage and financially motivated intrusions, known for supply chain compromises",
		},
		{
			Name:        "LockBit",
			Aliases:     nil,
			Attribution: "Ransomware gang",
			Motivation:  "financial",
			TechniqueIDs: []string{
				"T1486", "T1490", "T1021.002", "T1053.005", "T1059.001",
				"T1059.003", "T1003.001", "T1562.001", "T1070.001", "T1110",
			},
			Description: "Prolific ransomware-as-a-service operation responsible for a large share of global ransomware attacks across all sectors",
		},
		{
			Name:        "Scattered Spider",
			Aliases:     []string{"Octo Tempest", "0ktapus"},
			Attribution: "Ransomware/extortion",
			Motivation:  "financial",
			TechniqueIDs: []string{
				"T1558.003", "T1548.002", "T1567.002", "T1566.001", "T1078",
				"T1059.001", "T1021.001", "T1087.002", "T1482",
			},
			Description: "English-speaking threat group specializing in social engineering, SIM swapping, and identity provider abuse to gain access for ransomware and data extortion",
		},
		{
			Name:        "Conti",
			Aliases:     []string{"Wizard Spider"},
			Attribution: "Ransomware gang",
			Motivation:  "financial",
			TechniqueIDs: []string{
				"T1003.006", "T1021.002", "T1486", "T1490", "T1059.001",
				"T1053.005", "T1110", "T1071.001", "T1562.001", "T1070.001",
			},
			Description: "Russian-speaking ransomware group known for high-volume attacks on healthcare, government, and critical infrastructure before fragmenting into successor groups",
		},
		{
			Name:        "Sandworm",
			Aliases:     []string{"Voodoo Bear", "Iridium"},
			Attribution: "Russia/GRU Unit 74455",
			Motivation:  "disruption",
			TechniqueIDs: []string{
				"T1486", "T1489", "T1195.002", "T1059.001", "T1059.003",
				"T1562.001", "T1070.001", "T1021.002", "T1047",
			},
			Description: "Russian GRU unit responsible for destructive attacks including NotPetya, Olympic Destroyer, and Ukrainian power grid disruptions",
		},
		{
			Name:        "BlackCat/ALPHV",
			Aliases:     []string{"Noberus"},
			Attribution: "Ransomware gang",
			Motivation:  "financial",
			TechniqueIDs: []string{
				"T1486", "T1490", "T1059", "T1059.001", "T1562.001",
				"T1021.002", "T1053.005", "T1078", "T1003.001",
			},
			Description: "Ransomware group operating a Rust-based ransomware-as-a-service platform with cross-platform capabilities and triple extortion tactics",
		},
	}
}

// ActorsForTechnique returns all threat actors that use the given technique.
func ActorsForTechnique(techniqueID string, actors []ThreatActor) []ThreatActor {
	var result []ThreatActor
	for _, a := range actors {
		for _, t := range a.TechniqueIDs {
			if t == techniqueID {
				result = append(result, a)
				break
			}
		}
	}
	return result
}

// TechniquesForActor returns technique IDs for a named actor.
func TechniquesForActor(name string, actors []ThreatActor) []string {
	for _, a := range actors {
		if a.Name == name {
			return a.TechniqueIDs
		}
	}
	return nil
}
