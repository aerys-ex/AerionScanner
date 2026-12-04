#Requires -Version 5.1

# AerionScanner Shared Types
# This module defines the core data structures used across all modules
# Must be loaded first (listed first in NestedModules)

# Detection result from scanning a line/file
class DetectionResult {
    [string] $MatchedKeyword
    [string] $SourceText
    [string] $SourceType
    [string] $Context
    [bool]   $IsChat
    [DateTime] $Timestamp

    DetectionResult([string] $keyword, [string] $source, [string] $type, [string] $ctx, [bool] $chat, [DateTime] $ts) {
        $this.MatchedKeyword = $keyword
        $this.SourceText = $source
        $this.SourceType = $type
        $this.Context = $ctx
        $this.IsChat = $chat
        $this.Timestamp = $ts
    }
}

# Collected file metadata for manifest
class CollectedFile {
    [string] $Path
    [string] $Name
    [string] $Source
    [DateTime] $Time
    [string] $Extension
    [long]   $Size
    [string] $Hash

    CollectedFile([string] $path, [string] $name, [string] $source, [DateTime] $time, [string] $ext, [long] $size) {
        $this.Path = $path
        $this.Name = $name
        $this.Source = $source
        $this.Time = $time
        $this.Extension = $ext
        $this.Size = $size
        $this.Hash = ''
    }
}

# Jar metadata extracted by -DeepJars
class JarMetadata {
    [string[]] $Ids
    [string[]] $NestedJars
    [string[]] $ClassHits
    [string]   $Agent
    [bool]     $HasClasses
    [bool]     $HasMetadata

    JarMetadata() {
        $this.Ids = @()
        $this.NestedJars = @()
        $this.ClassHits = @()
        $this.Agent = ''
        $this.HasClasses = $false
        $this.HasMetadata = $false
    }
}

# Resource pack analysis result
class PackReport {
    [string] $Name
    [string] $Description
    [bool]   $IsPack
    [int]    $BlockTextureCount
    [System.Collections.Generic.List[string]] $SeeThroughBlocks
    [System.Collections.Generic.List[string]] $HiddenBlocks
    [string] $Error

    PackReport([string] $name) {
        $this.Name = $name
        $this.Description = ''
        $this.IsPack = $false
        $this.BlockTextureCount = 0
        $this.SeeThroughBlocks = New-Object System.Collections.Generic.List[string]
        $this.HiddenBlocks = New-Object System.Collections.Generic.List[string]
        $this.Error = ''
    }
}

# Timeline event for chronological view
class TimelineEvent {
    [DateTime] $Time
    [string]   $Kind
    [string]   $What
    [string]   $SourcePath

    TimelineEvent([DateTime] $time, [string] $kind, [string] $what, [string] $source = '') {
        $this.Time = $time
        $this.Kind = $kind
        $this.What = $what
        $this.SourcePath = $source
    }
}

# Scan context passed to all collectors
class ScanContext {
    [string]           $Version
    [DateTime]         $RunStart
    [string]           $ComputerName
    [string]           $ScriptHash
    [bool]             $Quick
    [bool]             $Forensics
    [bool]             $DeepJars
    [bool]             $NoZip
    [bool]             $NoOpen
    [bool]             $WhatIf
    [bool]             $HasSince
    [DateTime]         $SinceTime
    [int]              $MaxLogLines
    [string[]]         $ExtraRoots
    [string[]]         $UserHomes
    [string[]]         $RootsAll
    [bool]             $IsAdmin
    [string]           $OtherHome
    [System.Collections.Generic.List[string]] $ReadErrors
    [hashtable]        $ReadErrorCount
    [hashtable]        $ReadErrSeen
    [System.Collections.Generic.List[TimelineEvent]] $Timeline
    [hashtable]        $JarCache
    [hashtable]        $PackSeen
    [int]              $JarsOpened
    [int]              $PacksChecked
    [int]              $PackFindings
    [System.Collections.Generic.List[DetectionResult]] $AllDetections
    [System.Collections.Generic.List[CollectedFile]] $Copied
    [hashtable]        $KeywordCounts
    [int]              $KeywordTotal

    ScanContext() {
        $this.ReadErrors = New-Object System.Collections.Generic.List[string]
        $this.ReadErrorCount = @{ Count = 0 }
        $this.ReadErrSeen = @{}
        $this.Timeline = New-Object System.Collections.Generic.List[TimelineEvent]
        $this.JarCache = @{}
        $this.PackSeen = @{}
        $this.JarsOpened = 0
        $this.PacksChecked = 0
        $this.PackFindings = 0
        $this.AllDetections = New-Object System.Collections.Generic.List[DetectionResult]
        $this.Copied = New-Object System.Collections.Generic.List[CollectedFile]
        $this.KeywordCounts = @{}
        $this.KeywordTotal = 0
    }
}

# Configuration for custom detections
class DetectionConfig {
    [string[]] $ClientNames
    [string[]] $AmbiguousNames
    [string[]] $SpecialNames
    [string[]] $ModuleTerms
    [string[]] $ExploitTerms
    [string[]] $CheatPackages
    [string[]] $SeeThroughKeys
    [string[]] $ClientConfigNames
    [hashtable[]] $JavaArgPatterns

    DetectionConfig() {
        $this.ClientNames = @(
            'meteor client','meteorclient','meteor-client','meteor_client','wurst','liquidbounce','liquid bounce','fdpclient','fdp client',
            'bleachhack','bleach hack','salhack','sal hack','thunderhack','thunder hack','rusherhack','rusher hack','aristois','nodus',
            'konas','phobos','3arthh4ck','earthhack','gamesense','kamiblue','kami blue','forgehax','huzuni','seppuku','trollhack',
            'xulu','baritone','bananaplus','banana plus','skillclient','skill client','novoline','astolfo','doomsday',
            'pandaware','dortware','ravenb','raven b+','slinky','fastclient','fast client','dreamclient',
            'nursultan','wexside','akrien','deadcode',
            'horion','nitr0',
            'ghost client','ghostclient','cheat client','cheatclient','hacked client','hackedclient','hack client','hackclient',
            'vape.gg','wurstclient.net','meteorclient.com','liquidbounce.net','rusherhack.org','unknowncheats','mpgh.net'
        )
        $this.AmbiguousNames = @(
            'future','impact','rise','sigma','moon','drip','remix','flux','entropy','raven','intent','azura','exhibition','tenacity',
            'inertia','zeroday','whiteout','adjust','dream','opai','myau','hanabi','wolfram','ares','ethereal','jigsaw','augustus',
            'celestial','expensive','cosmos','pyro','orion','prestige','osiris','vape','nightx','zephyr','coffee','excellent'
        )
        $this.SpecialNames = @('vape[\s_\-]?v[0-9]','vape[\s_\-]?lite')
        $this.ModuleTerms = @(
            'killaura','kill aura','aimbot','aim bot','aimassist','aim assist','triggerbot','trigger bot','autoclicker','auto clicker',
            'autoclick','auto click','crystalaura','crystal aura','autocrystal','auto crystal','anchoraura','anchor aura','autototem',
            'auto totem','nofall','no fall','noslow','no slow','antiknockback','anti knockback','antikb','anti kb','bhop','bunnyhop',
            'bunny hop','speedhack','speed hack','flyhack','fly hack','scaffold','scaffoldwalk','scaffold walk','cheststealer',
            'chest stealer','antibot','anti bot','autoarmor','auto armor','reach hack','reachhack','wallhack','wall hack',
            'xray','x-ray','freecam','cheat engine'
        )
        $this.ExploitTerms = @('jndi:','log4shell','crash exploit','crasher','bookban','nbt crash','packet exploit')
        $this.CheatPackages = @('meteordevelopment','wurstclient','net/wurstclient','org/liquidbounce','liquidbounce','novoline','rusherhack','nursultan','horion')
        $this.SeeThroughKeys = @('stone','deepslate','netherrack','dirt','andesite','diorite','granite','tuff','calcite','blackstone','basalt','end_stone','gravel','nether_gold_ore','nether_quartz_ore')
        $this.ClientConfigNames = @(
            '.vape','vape','.meteor','.wurst','.liquidbounce','.novoline','.rusherhack','.astolfo',
            '.tenacity','.konas','.phobos','.gamesense','.interium','.whiteout','.rise','.future','.sigma','.exhibition'
        )
        $this.JavaArgPatterns = @(
            @{ Rx = '(?i)-javaagent:\S+';                What = 'Java agent (-javaagent)' },
            @{ Rx = '(?i)-agentlib:\S+';                 What = 'native agent (-agentlib)' },
            @{ Rx = '(?i)-agentpath:\S+';                What = 'native agent (-agentpath)' },
            @{ Rx = '(?i)-Xbootclasspath(?:/a|/p)?:\S+'; What = 'boot classpath override' },
            @{ Rx = '(?i)-Dfml\.coreMods\.load=\S+';     What = 'Forge coremod injection' }
        )
    }
}

Export-ModuleMember -Variable DetectionConfig