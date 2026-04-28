#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Define the rule structure
typedef struct Rule {
    char src_ip[16];    // IPv4 only
    char dst_ip[16];
    int src_port;
    int dst_port;
    char protocol[5];   // TCP/UDP
    char action[6];     // ALLOW/DENY
    struct Rule *next;  // linked list pointer
} Rule;

typedef struct {
    char src_ip[16];    // Source IP address as string
    char dst_ip[16];    // Destination IP address as string
    int src_port;       // Source port number
    int dst_port;       // Destination port number
    char protocol[5];   // Protocol as string: "tcp" or "udp"
} Packet;
#define TABLE_SIZE 256

typedef struct HashNode {
    Rule *rule_list;       // Linked list of rules for this hash
    struct HashNode *next; // For chaining (in case of collisions)
} HashNode;

typedef struct TrieNode {
    struct TrieNode *zero;   // bit 0
    struct TrieNode *one;    // bit 1
    int is_end;              // marks end of a prefix
    char action[6];          // ALLOW / DENY
} TrieNode;

HashNode* hash_table[TABLE_SIZE]; // Initialize to NULL automatically
// Function to create a new rule node from parsed data
Rule* create_rule(char *src_ip, char *dst_ip, int src_port, int dst_port,
                  char *protocol, char *action) {
    Rule *r = (Rule*)malloc(sizeof(Rule));
    if (!r) {
        printf("Memory allocation failed\n");
        exit(1);
    }
    strncpy(r->src_ip, src_ip, 15);
    r->src_ip[15] = '\0';
    strncpy(r->dst_ip, dst_ip, 15);
    r->dst_ip[15] = '\0';
    r->src_port = src_port;
    r->dst_port = dst_port;
    strncpy(r->protocol, protocol, 4);
    r->protocol[4] = '\0';
    strncpy(r->action, action, 5);
    r->action[5] = '\0';
    r->next = NULL;
    return r;
}

// Function to insert a rule at the beginning of the linked list
void insert_rule(Rule **head, Rule *new_rule) {
    new_rule->next = *head;
    *head = new_rule;
}

// Function to print all rules
void print_rules(Rule *head) {
    Rule *current = head;
    while (current) {
        printf("%s -> %s | %d -> %d | %s | %s\n",
               current->src_ip, current->dst_ip,
               current->src_port, current->dst_port,
               current->protocol, current->action);
        current = current->next;
    }
}

// Function to free all rules
void free_rules(Rule *head) {
    Rule *current = head;
    while (current) {
        Rule *tmp = current;
        current = current->next;
        free(tmp);
    }
}

#define TABLE_SIZE 256  // adjust as needed

unsigned int hash(char *protocol, int port) {
    unsigned int h = 0;
    for (int i = 0; protocol[i] != '\0'; i++)
        h = h * 31 + protocol[i];   // simple string hash
    h += port;
    return h % TABLE_SIZE;
}
void insert_rule_hash(Rule *r) {
    unsigned int idx = hash(r->protocol, r->dst_port);

    // If there is no node yet at this index, create one
    if (!hash_table[idx]) {
        hash_table[idx] = (HashNode*)malloc(sizeof(HashNode));
        hash_table[idx]->rule_list = r;
        hash_table[idx]->next = NULL;
    } else {
        // Collision: insert at the end of the rule list in this bucket
        Rule *cur = hash_table[idx]->rule_list;
        while (cur->next) cur = cur->next;
        cur->next = r;
    }
}
void print_hash_table() {
    for (int i = 0; i < TABLE_SIZE; i++) {
        if (hash_table[i]) {
            printf("Bucket %d:\n", i);
            Rule *cur = hash_table[i]->rule_list;
            while (cur) {
                printf("  %s -> %s | %d -> %d | %s | %s\n",
                       cur->src_ip, cur->dst_ip,
                       cur->src_port, cur->dst_port,
                       cur->protocol, cur->action);
                cur = cur->next;
            }
        }
    }
}
Rule* lookup_packet(Packet *p) {
    unsigned int idx = hash(p->protocol, p->dst_port);

    HashNode *bucket = hash_table[idx];
    if (!bucket) return NULL;

    Rule *cur = bucket->rule_list;

    while (cur) {
        if (strcasecmp(cur->protocol, p->protocol) == 0 &&
            cur->dst_port == p->dst_port &&
            strcmp(cur->dst_ip, p->dst_ip) == 0) {
            return cur;   // ✅ RETURN MATCH HERE
        }
        cur = cur->next;
    }

    return NULL;
}


TrieNode* create_node() {
    TrieNode *node = (TrieNode*)malloc(sizeof(TrieNode));
    node->zero = NULL;
    node->one = NULL;
    node->is_end = 0;
    node->action[0] = '\0';  
    return node;
}
unsigned int ip_to_int(char *ip_str) {
    unsigned int b1, b2, b3, b4;

    sscanf(ip_str, "%u.%u.%u.%u", &b1, &b2, &b3, &b4);

    return (b1 << 24) | (b2 << 16) | (b3 << 8) | b4;
}

void insert_prefix(TrieNode *root, char *ip_str, int prefix_len, char *action) {
    unsigned int ip = ip_to_int(ip_str);
    TrieNode *current = root;

    for (int i = 31; i >= 32 - prefix_len; i--) {
        int bit = (ip >> i) & 1;

        if (bit == 0) {
            if (current->zero == NULL)
                current->zero = create_node();
            current = current->zero;
        } else {
            if (current->one == NULL)
                current->one = create_node();
            current = current->one;
        }
    }

    current->is_end = 1;
    strcpy(current->action, action);
}

char* search_trie(TrieNode *root, char *ip_str) {
    unsigned int ip = ip_to_int(ip_str);
    TrieNode *current = root;
    char *result = NULL;

    for (int i = 31; i >= 0; i--) {
        if (current == NULL)
            break;

        if (current->is_end)
            result = current->action;

        int bit = (ip >> i) & 1;

        if (bit == 0)
            current = current->zero;
         else
            current = current->one;
    }

    if (current && current->is_end)
        result = current->action;

    return result;
}

int main() {
TrieNode *root = create_node();

memset(hash_table, 0, sizeof(hash_table));

/* Insert prefix rules */
insert_prefix(root, "192.168.0.0", 16, "ALLOW");
insert_prefix(root, "192.168.1.0", 24, "DENY");
insert_prefix(root, "10.0.0.0", 8, "ALLOW");

char *result;

/* Test IPs */
result = search_trie(root, "192.168.1.25");
if (result)
    printf("IP 192.168.1.25 → %s\n", result);
else
    printf("No match for 192.168.1.25\n");

result = search_trie(root, "192.168.2.10");
if (result)
    printf("IP 192.168.2.10 → %s\n", result);
else
    printf("No match for 192.168.2.10\n");

result = search_trie(root, "10.5.6.7");
if (result)
    printf("IP 10.5.6.7 → %s\n", result);
else
    printf("No match for 10.5.6.7\n");
    

    FILE *fp = fopen("rules.txt", "r");
    if (!fp) {
        perror("Cannot open rules.txt");
        return 1;
    }

    char line[100];
    Rule *head = NULL;

    while (fgets(line, sizeof(line), fp)) {
        char src_ip[16], dst_ip[16], protocol[5], action[6];
        int src_port, dst_port;

        // Parse the line: src_ip dst_ip src_port dst_port protocol action
        if (sscanf(line, "%15s %15s %d %d %4s %5s",
                   src_ip, dst_ip, &src_port, &dst_port, protocol, action) == 6) {
            Rule *r = create_rule(src_ip, dst_ip, src_port, dst_port, protocol, action);
            insert_rule(&head, r);
            insert_rule_hash(r);     // insert into hash table
        }
        
    }
    print_hash_table();  // Step 2c: verify hash table
        
    fclose(fp);

    printf("Loaded firewall rules:\n");
    print_rules(head);
    printf("\n--- Packet Testing ---\n");


Packet pkt = {"192.168.1.1", "10.0.0.1", 1024, 80, "tcp"};
Rule *matched = lookup_packet(&pkt);

if (matched) {
    printf("Packet matched rule: %s -> %s | %d -> %d | %s | %s\n",
           matched->src_ip, matched->dst_ip,
           matched->src_port, matched->dst_port,
           matched->protocol, matched->action);
} else {
    printf("No matching rule found for packet\n");
}

    free_rules(head);

    printf("\n--- Trie Testing ---\n");


result = search_trie(root, "192.168.1.25");
printf("192.168.1.25 -> %s\n", result);

result = search_trie(root, "10.0.0.5");
printf("10.0.0.5 -> %s\n", result);

    return 0;
}