/**
 * Data Broker Scanner
 * Part of Data Discovery Module - Letter G
 * 
 * Scans known data broker platforms for target's information
 */

export interface BrokerProfile {
  brokerId: string;
  brokerName: string;
  category: 'people_search' | 'background_check' | 'financial' | 'marketing' | 'health' | 'insurance';
  found: boolean;
  dataTypes: string[];
  optOutUrl?: string;
  optOutDifficulty: 'easy' | 'medium' | 'hard' | 'requires_notary';
  lastScanned: Date;
  profileUrl?: string;
}

export class DataBrokerScanner {
  private knownBrokers = [
    { id: 'acxiom', name: 'Acxiom', category: 'marketing', url: 'https://www.acxiom.com/optout/' },
    { id: 'experian', name: 'Experian', category: 'financial', url: 'https://www.experian.com/optout' },
    { id: 'equifax', name: 'Equifax', category: 'financial', url: 'https://www.equifax.com/optout' },
    { id: 'transunion', name: 'TransUnion', category: 'financial', url: 'https://www.transunion.com/optout' },
    { id: 'lexisnexis', name: 'LexisNexis', category: 'background_check', url: 'https://consumer.risk.lexisnexis.com/optout' },
    { id: 'oracle-data', name: 'Oracle Data', category: 'marketing', url: 'https://www.oracle.com/legal/privacy/opt-out.html' },
    { id: 'peopledatalabs', name: 'People Data Labs', category: 'marketing', url: null },
    { id: 'clearbit', name: 'Clearbit', category: 'marketing', url: 'https://clearbit.com/privacy' },
    { id: 'fullcontact', name: 'FullContact', category: 'marketing', url: 'https://www.fullcontact.com/privacy/opt-out/' },
    { id: 'towerdata', name: 'TowerData', category: 'marketing', url: 'https://www.towerdata.com/opt-out' },
    { id: 'peekyou', name: 'PeekYou', category: 'people_search', url: 'https://www.peekyou.com/optout.php' },
    { id: 'spokeo', name: 'Spokeo', category: 'people_search', url: 'https://www.spokeo.com/opt_out' },
    { id: 'whitepages', name: 'Whitepages', category: 'people_search', url: 'https://support.whitepages.com/hc/en-us/articles/115010106866' },
    { id: 'beenverified', name: 'BeenVerified', category: 'background_check', url: 'https://www.beenverified.com/opt-out' },
    { id: 'truthfinder', name: 'TruthFinder', category: 'background_check', url: 'https://www.truthfinder.com/opt-out' },
    { id: 'instantcheckmate', name: 'Instant Checkmate', category: 'background_check', url: 'https://www.instantcheckmate.com/opt-out' },
    { id: 'intelius', name: 'Intelius', category: 'people_search', url: 'https://www.intelius.com/opt-out' },
    { id: 'radar', name: 'Radar', category: 'marketing', url: 'https://radar.com/privacy' },
  ];

  /**
   * Scan all known data brokers for a target
   */
  async scanAllBrokers(name: string, email?: string): Promise<BrokerProfile[]> {
    const results: BrokerProfile[] = [];
    
    for (const broker of this.knownBrokers) {
      const profile = await this.scanBroker(broker.id, name, email);
      results.push(profile);
    }
    
    return results;
  }

  /**
   * Scan a specific broker
   */
  async scanBroker(brokerId: string, name: string, email?: string): Promise<BrokerProfile> {
    const broker = this.knownBrokers.find(b => b.id === brokerId);
    
    if (!broker) {
      return {
        brokerId,
        brokerName: 'Unknown',
        category: 'marketing',
        found: false,
        dataTypes: [],
        optOutDifficulty: 'hard',
        lastScanned: new Date()
      };
    }

    // In production, this would actually check the broker's website
    // For now, return the known data
    return {
      brokerId,
      brokerName: broker.name,
      category: broker.category as BrokerProfile['category'],
      found: false, // Would be determined by actual scan
      dataTypes: this.getDataTypesForCategory(broker.category),
      optOutUrl: broker.url || undefined,
      optOutDifficulty: this.getDifficultyForBroker(broker.id),
      lastScanned: new Date()
    };
  }

  private getDataTypesForCategory(category: string): string[] {
    const types: Record<string, string[]> = {
      'marketing': ['email', 'name', 'address', 'phone', 'demographics', 'interests', 'online behavior'],
      'people_search': ['name', 'address', 'phone', 'relatives', 'age', 'birthdate', 'associates'],
      'background_check': ['criminal records', 'court records', 'address history', 'employment history', 'education'],
      'financial': ['credit info', 'bank accounts', 'transactions', 'insurance'],
      'health': ['medical records', 'prescriptions', 'insurance claims'],
      'insurance': ['claims history', 'risk factors', 'demographics']
    };
    return types[category] || ['unknown'];
  }

  private getDifficultyForBroker(brokerId: string): BrokerProfile['optOutDifficulty'] {
    const difficultyMap: Record<string, BrokerProfile['optOutDifficulty']> = {
      'acxiom': 'easy',
      'experian': 'easy',
      'equifax': 'easy',
      'transunion': 'easy',
      'lexisnexis': 'hard',
      'oracle-data': 'medium',
      'peekyou': 'medium',
      'spokeo': 'medium',
      'whitepages': 'easy',
      'beenverified': 'medium',
      'truthfinder': 'medium',
      'instantcheckmate': 'medium',
      'intelius': 'medium',
    };
    return difficultyMap[brokerId] || 'hard';
  }

  /**
   * Generate prioritized removal list
   */
  generateRemovalPriority(profiles: BrokerProfile[]): BrokerProfile[] {
    return profiles
      .filter(p => p.found)
      .sort((a, b) => {
        // Sort by difficulty (easy first), then by category risk
        const difficultyOrder = { 'easy': 0, 'medium': 1, 'hard': 2, 'requires_notary': 3 };
        return difficultyOrder[a.optOutDifficulty] - difficultyOrder[b.optOutDifficulty];
      });
  }
}

export default DataBrokerScanner;
