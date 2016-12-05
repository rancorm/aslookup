/**
*
* aslookup.c : IP-ASN and vice versa
* Author: Jonathan Cormier <jonathan@cormier.co>
*
* Command line tool to resolve BGP Autonmous System (AS) numbers
* and resolve IP address to their orign AS, and maybe some simple tracing.
*
* I have no idea if this tool will be useful or not, but here it is... 
*
* If one wants to find the origin AS of an Internet Protocol (IP) address, just do:
*
* $ aslookup 8.8.8.8
*
**/
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

#include <unistd.h>
#include <errno.h>

/* For is_asn function */
#include <limits.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* getaddrinfo(3) */
#include <sys/types.h>
#include <netdb.h>

#ifndef TRUE
#define TRUE 1
#endif

#ifndef FALSE
#define FALSE 0
#endif

/* Limits */
#define ASLOOKUP_ASN_MIN 1
#define ASLOOKUP_ASN_MAX 64511
/* Private AS range 64512-65535 */
#define ASLOOKUP_TTL_OUT 64

/* Query types */
#define ASLOOKUP_QUERY_TYPE_NONE 0x0
#define ASLOOKUP_QUERY_TYPE_ORIGIN 0x1
#define ASLOOKUP_QUERY_TYPE_ORIGIN6 0x2
#define ASLOOKUP_QUERY_TYPE_ASN 0x3
#define ASLOOKUP_QUERY_TYPE_PEER 0x4

#define ASLOOKUP_QUERY_SUCCESS 0x0
#define ASLOOKUP_QUERY_FAILURE 0x1

#define ASLOOKUP_INIT_SUCCESS 0x0
#define ASLOOKUP_INIT_FAILURE 0x1

#define ASLOOKUP_DNS_QUERY_A 0x1
#define ASLOOKUP_DNS_QUERY_TXT 0x10

/* Team Cymru zone information */
#define ASLOOKUP_ZONE_DOMAIN "cymru.com"
#define ASLOOKUP_ZONE_ASN "asn."ASLOOKUP_ZONE_DOMAIN
#define ASLOOKUP_ZONE_ORIGIN "origin."ASLOOKUP_ZONE_ASN
#define ASLOOKUP_ZONE_ORIGIN6 "origin6."ASLOOKUP_ZONE_ASN
#define ASLOOKUP_ZONE_PEER "peer."ASLOOKUP_ZONE_ASN

#define ASLOOKUP_EXIT_SUCCESS 0x0
#define ASLOOKUP_EXIT_FAILURE 0x1

/* Usual getopt stuff */
#define ASLOOKUP_GETOPT_NONE 0x0
#define ASLOOKUP_GETOPT_HELP 0x1
#define ASLOOKUP_GETOPT_VERSION 0x2
#define ASLOOKUP_GETOPT_VERBOSE 0x4
#define ASLOOKUP_GETOPT_4 0x8
#define ASLOOKUP_GETOPT_6 0x10
#define ASLOOKUP_GETOPT_ASN 0x20
#define ASLOOKUP_GETOPT_PEER 0x40

#define ASLOOKUP_GETOPTS "46apVvh::"
#define ASLOOKUP_ARGS "46apVvh"

#define ASLOOKUP_VERSION "0.1"

/* Simple zone type to hostname matrix */
struct as_zone {
	int type;
	char *value;
} as_zones[] = {
	ASLOOKUP_QUERY_TYPE_ORIGIN, ASLOOKUP_ZONE_ORIGIN,
	ASLOOKUP_QUERY_TYPE_ORIGIN6, ASLOOKUP_ZONE_ORIGIN6,
	ASLOOKUP_QUERY_TYPE_ASN, ASLOOKUP_ZONE_ASN,
	ASLOOKUP_QUERY_TYPE_PEER, ASLOOKUP_ZONE_PEER,
	0, NULL
};

/* aslookup application */
typedef struct as_pack {
	/* Socket to send DNS packets */
	int s;

	/* Query information */
	int query_type;	

	/* Application options */
	unsigned char options;
} as_pack_t;

/* DNS Header */
struct as_dns_hdr {
	u_short id;

	u_char rd:1;
	u_char tc:1;
	u_char aa:1;
	u_char opcode:4;
	u_char qr:1;
	u_char rcode:4;
	u_char cd:1;
	u_char ad:1;
	u_char z:1;

	/* Recursion available */
	u_char ra:1;
	
	/* Number of questions */
	u_short q_count;
	/* Number of answers */
	u_short ans_count;
	/* Number of authority entries */
	u_short auth_count;
	/* Number of resource entries */
	u_short add_count;
};

/* DNS Question */
struct as_dns_question {
	u_short qtype;
	u_short qclass;
};

/* DNS Query */
struct as_dns_query {
	u_char *name;
	struct as_dns_question *question;
};

/* DNS Resource Data (packed) */
#pragma pack(push, 1)
struct as_dns_rdata {
	u_short type;
	u_short _class;
	u_int ttl;
	u_short data_len;
};
#pragma pack(pop)

/* DNS Resource Record */
struct as_dns_rr {
	u_char *name;
	struct as_dns_rdata *resource;
	u_char *rdata; 
};

/* Query type to zone */
char *
q2z(int type) {
	struct as_zone *zones;
	
	/* Loop through zones, checking for type */
	for (zones = as_zones; zones->value != NULL; zones++) {
		/* Return zone for query type */
		if (zones->type == type) {
			return (zones->value);
		}
	}

	return (NULL);
}

/* Simle interface to getaddrinfo */
struct addrinfo *
resolv(const char *host, const char *serv, int family, int socktype) {
	int n;
	struct addrinfo hints, *res;
	
	memset(&hints, 0, sizeof(struct addrinfo));
	
	hints.ai_flags = AI_CANONNAME;
	hints.ai_family = family;
	hints.ai_socktype = socktype;

	n = getaddrinfo(host, serv, &hints, &res);
	
	/* Failed to resolve */
	if (n != 0) {
		return(NULL);
	}

	return(res);
}

char *
hostname2nn(unsigned char *dns, unsigned char *hostname, size_t hsize) {
	int lock, i;
	int hlen;

	lock = 0;

	/* Append . (period) to hostname */
	strncat(hostname, ".", hsize);

	hlen = strlen(hostname);

	/* Loop over hostname */
	for (i = 0; i < hlen; i++) {
		/* Each time we incounter a period calculate it's length */
		if (hostname[i] == '.') {
			*dns++ = i - lock;

			/* Copy part to dns */			
			for (;lock < i; lock++) {
				*dns++ = hostname[lock];
			}

			/* Increase lock count */
			lock++;
		}
	}

	/* Terminate */
	*dns++ = '\0';
}

void
pr(const char *format, ...) {
	va_list argptr;
	va_start(argptr, format);

	/* This is a function instead of a preprocessor macro is because in future version we
	   might manipulate the string before printing to stdout */
	vfprintf(stdout, format, argptr);

	va_end(argptr);
}

void
pr_version(void) {
	pr("aslookup v%s\n", ASLOOKUP_VERSION);	
}

/* Output zone information to stdout */
void
pr_zones(void) {
	struct as_zone *zones;

	pr("\nZones:\n");

	/* Output zones */
	for (zones = as_zones; zones->value != NULL; zones++) {
		pr("%d: %s\n", zones->type, zones->value);
	}	
}

/* Reverse IP address string */
/* Free returned value */
char *
rev(char *str) {
	/* Reverse the input */
	char reversed_ip[INET_ADDRSTRLEN];
	in_addr_t addr;

        /* Get the textual address into binary format */
        inet_pton(AF_INET, str, &addr);

	/* Reverse the bytes in the binary address */
	addr = ((addr & 0xff000000) >> 24) |
        	((addr & 0x00ff0000) >>  8) |
		((addr & 0x0000ff00) <<  8) |
		((addr & 0x000000ff) << 24);

	/* And lastly get with textual representation */
	inet_ntop(AF_INET, &addr, reversed_ip, sizeof(reversed_ip));

	/* Dup string, reversed_ip is on the stack and we will need it. */
	return strdup(reversed_ip);
}

/* Output command line help */
void
usage(char *pname) {
	pr("aslookup v%s [Autonomous System Lookup Tool]\n\n", ASLOOKUP_VERSION);
	pr("Usage: %s -%s [ASN | IP Address]\n\n", pname, ASLOOKUP_ARGS);
	pr("  -4\tIPv4 to ASN (default)\n");
	pr("  -6\tIPv6 to ASN\n");
	pr("  -a\tASN Lookup\n");
	pr("  -p\tRetrieve Peers\n");
	pr("  -v\tVerbose\n");
	pr("  -V\tVersion\n");
	pr("  -h\tHelp\n\n");
	pr("Author: Jonathan Cormier <jonathan@cormier.co>\n");
}

/* ASN validation */
/* 0 - No, 1 - Yes */
int
is_asn(char *str) {
	int len = strlen(str);
	long number;
	char *end;

	if (len > 2) {
		/* Check for aAsS characters at the beginning of str */
		if (toupper(str[0]) != 'A' || toupper(str[1]) != 'S') {
			return TRUE;
		}
		
		/* Convert string to long */
		errno = 0;
		number = strtol(&str[2], &end, 10);
		
		/* Check if conversion failed */
		if ((errno = ERANGE &&
			(number == LONG_MAX || number == LONG_MIN)) ||
			(errno != 0 && number == 0)) {
			return FALSE;
		}

		/* No digits found */
		if (end == str) {
			return FALSE;
		}

		/* If the digits we found were between ASLOOKUP_ASN_MIN and ASLOOKUP_ASN_MAX */
		if (number >= ASLOOKUP_ASN_MIN &&
			number <= ASLOOKUP_ASN_MAX) {
#ifdef EBUG
			pr("AS number: %ld\n", number);
#endif /* EBUG */
			return TRUE;
		}
	}
	
	return FALSE;
}

int
aslookup_init(as_pack_t *pack) {
	pack->s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

	if (pack->s < 0) {
		return ASLOOKUP_INIT_FAILURE;
	}

#ifdef EBUG
	printf("aslookup_init: done\n");
#endif /* EBUG */

	return ASLOOKUP_INIT_SUCCESS;
}

void
aslookup_done(as_pack_t *pack) {
#ifdef EBUG
	printf("aslookup_done: done\n");
#endif /* EBUG */

	close(pack->s);
}

char *
ai2a(struct addrinfo *ai) {
	struct sockaddr_in *sin;

	sin = (struct sockaddr_in *)ai->ai_addr;

	return (inet_ntoa((struct in_addr)sin->sin_addr));
}

int
aslookup_query(as_pack_t *pack, char *query) {
	unsigned char buf[65535], *nn, *qname, *zserver, *qans;
	struct sockaddr_in *ans, dest;
	struct as_dns_hdr *dns_hdr;
	struct as_dns_question *dns_q;
	struct addrinfo *zone_ai;
	unsigned int nn_len;
	/* Query packet size */
	/* Query for A record, what size of packet? */
	int packet_size = 8 + 12 + 27;
	int type = pack->query_type;
	int i;

#ifdef EBUG
	int index;
#endif /* EBUG */	

	/* Convert query type to zone server */
	zserver = q2z(type);

#ifdef EBUG
	fprintf(stderr, "Sending query '%s' to '%s'\n", query, zserver);
#endif /* EBUG */

	/* Resolve destination zone server hostname to IP address */
	zone_ai = resolv(zserver, NULL, AF_UNSPEC, SOCK_DGRAM);

	if (zone_ai == NULL) {
		return ASLOOKUP_QUERY_FAILURE;
	}

	/* Allocate memory for build of DNS name using name compression */ 
	/* len+1 for query and appending . that hostname2nn has to do */
	//nn_len = strlen(query) + 1;
	//nn = (char *)malloc(nn_len);

	/* Check for allocation and length */
	//if (nn == NULL || nn_len != (strlen(query) + 1)) {
#ifdef EBUG
	//	fprintf(stderr, "%s: malloc() failure", __PRETTY_FUNCTION__);
#endif /* EBUG */
	//	return ASLOOKUP_QUERY_FAILURE;
	//}
	
	/* Build destination sockaddr from zone query */
	ans = (struct sockaddr_in *)zone_ai->ai_addr;

	dest.sin_family = AF_INET;
	dest.sin_port = htons(53);
	dest.sin_addr.s_addr = ans->sin_addr.s_addr;

	/* Build query packet */
	dns_hdr = (struct as_dns_hdr *)&buf;
	dns_hdr->id = (unsigned short)htons(getpid());
	dns_hdr->qr = 0;
	dns_hdr->opcode = 0;
	dns_hdr->aa = 0;
	dns_hdr->tc = 0;
	dns_hdr->rd = 1;
	dns_hdr->ra = 0;
	dns_hdr->z = 0;
	dns_hdr->ad = 0;
	dns_hdr->cd = 0;
	dns_hdr->rcode = 0;
	dns_hdr->q_count = htons(1);
	dns_hdr->ans_count = 0;
	dns_hdr->auth_count = 0;
	dns_hdr->add_count = 0;

	/* Query section */
	qname = (unsigned char *)&buf[sizeof(struct as_dns_hdr)];

	/* Convert query hostname to DNS name notation */	
	hostname2nn(qname, query, sizeof(buf) - sizeof(struct as_dns_hdr));

#ifdef EBUG
	fprintf(stderr, "Sending query to DNS server '%s'\n", ai2a(zone_ai));
	fprintf(stderr, "Sending query:");

	/* Output domain string */
	for (index = 0; index < strlen(qname) + 1; index++) {
		fprintf(stderr, "%.2x ", qname[index]);
	}

	fprintf(stderr, "\n");
#endif /* EBUG */

	/* Question */
	dns_q = (struct as_dns_question *)&buf[sizeof(struct as_dns_hdr) + strlen(qname) + 1];
	dns_q->qtype = htons(ASLOOKUP_DNS_QUERY_TXT);
	dns_q->qclass = htons(1);

	if (sendto(pack->s, (char *)buf, sizeof(struct as_dns_hdr) + 
		(strlen((const char *)qname) + 1) + 
		sizeof(struct as_dns_question), 0, (struct sockaddr *)&dest, sizeof(dest)) < 0) {
#ifdef EBUG
		fprintf(stderr, "Error sending query");
#endif /* EBUG */

		return ASLOOKUP_QUERY_FAILURE;
    	}

	/* Receive answers */
	i = sizeof(dest);
	printf("\nReceiving answer...");

	if (recvfrom(pack->s, (char *)buf, 65536, 0, (struct sockaddr *)&dest, (socklen_t *)&i) < 0) {
        	perror("recvfrom");
	}

	dns_hdr = (struct as_dns_hdr *)buf;

	/* Move head of DNS header and question */
 	qans = &buf[sizeof(struct as_dns_hdr) + (strlen((const char *)qname) + 1) + sizeof(struct as_dns_question)];
 
	printf("\nThe response contains:\n");
	printf("\n %d Questions", ntohs(dns_hdr->q_count));
	printf("\n %d Answers", ntohs(dns_hdr->ans_count));
	printf("\n %d Authoritative Servers", ntohs(dns_hdr->auth_count));
	printf("\n %d Additional records\n\n", ntohs(dns_hdr->add_count));

	/* Output written bytes if verbose is enabled */
	if (pack->options & ASLOOKUP_GETOPT_VERBOSE) {
		printf("Sent: %d bytes of data\n", packet_size);
	}
	
	/* Always clean up after ourselves */
	freeaddrinfo(zone_ai);
	// free(nn);

	return ASLOOKUP_QUERY_SUCCESS;
}

extern char *optarg;
extern int optopt;

/* Application entry point */
int
main(int argc, char *argv[]) {
	int opt, index;
	int is_ip = FALSE;
	char *query;	

	/* aslookup app structure */
	/* on the stack for now, move to heap later) */
	as_pack_t pack;

	char *argv0 = argv[0];
	pack.options = ASLOOKUP_GETOPT_NONE;

	/* Parse options */
	while ((opt = getopt(argc, argv, ASLOOKUP_GETOPTS)) != -1) {
		switch(opt) {
			case 'p':
				pack.query_type = ASLOOKUP_QUERY_TYPE_PEER;
				break;
			case 'a':
				pack.query_type = ASLOOKUP_QUERY_TYPE_ASN;
				break;
			case '6':
				pack.query_type = ASLOOKUP_QUERY_TYPE_ORIGIN6;
				break;
			case '4':
				pack.query_type = ASLOOKUP_QUERY_TYPE_ORIGIN;
				break;
			case 'v':
				pack.options |= ASLOOKUP_GETOPT_VERBOSE;
				break;
			case 'V':
				pr_version();
				exit(ASLOOKUP_EXIT_SUCCESS);
			case 'h': {
				usage(argv0);

				/* Output zone information */
				if (optarg) {
					switch(*optarg) {
						case 'h':
							pr_zones();
						default:
							break;
					}
				}

				exit(ASLOOKUP_EXIT_SUCCESS);
			}
			default:
				break;
		}
	}

	/* Adjust argv/c after parsing arguments */	
	argv += optind;
	argc -= optind;

#ifdef EBUG
	fprintf(stderr, "argc: %d\n", argc);

	/* Current version only sends one question per DNS packet */
	/* future version, will send multiple questions per DNS packet */
	for (index = 0; index < argc; index++) {
		fprintf(stderr, "argv[%d] = [%s]\n", index, argv[index]);
	}
#endif /* EBUG */

	/* Only need one argument. IP address or AS number. */
	if (argc == 1) {
		char *query = argv[0];
		is_ip = isdigit(query[0]);
		
		/* Found number, assume IP address. */
		if (is_ip) {
			/* Reverse the input */
			char *revip = rev(query);

#ifdef EBUG
			fprintf(stderr, "Reverse input: %s\n", revip);
#endif /* EBUG */	

			/* free memory, if some was given */
			if (revip) {
				free(revip);
			}

			/* How to determine IPv4 vs IPv6? Or just like the command line options handle it? */
			pack.query_type = ASLOOKUP_QUERY_TYPE_ORIGIN;
		} else {
			/* Test for valid AS number */
			if (is_asn(query) == FALSE) {
				fprintf(stderr, "%s: '%s' invalid AS. Try again.\n", query, argv0);
				
				usage(argv0);
				exit(ASLOOKUP_EXIT_FAILURE);
			}
	
#ifdef EBUG
			fprintf(stderr, "Valid ASN found in query '%s'\n", query);	
#endif /* EBUG */
	
			pack.query_type = ASLOOKUP_QUERY_TYPE_ASN;
		}

		aslookup_init(&pack);
	
		pr("Sending query for '%s'...\n", query);

		aslookup_query(&pack, query);
		aslookup_done(&pack);
	} else {
		usage(argv0);
	}

	exit(ASLOOKUP_EXIT_SUCCESS);
}

/* EOF */
