#ifdef ASSEMBLY_ANALYZER_SHARED
 #ifdef BUILDING_ASSEMBLY_ANALYZER
  #define AA_API __declspec(dllexport)
 #else //BUILDING_ASSEMBLY_ANALYZER
  #define AA_API __declspec(dllimport)
 #endif //BUILDING_ASSEMBLY_ANALYZER
#else //ASSEMBLY_ANALYZER_SHARED
 #define AA_API
#endif //ASSEMBLY_ANALYZER_SHARED

//Struct that holds the information about function
struct FunctionInfo {
    //Whenever pointer represents a valid function at all
    bool bIsValid;
    //Whenever this function represents a virtual function call thunk and doesn't represent the real function
    bool bIsVirtualFunction;
    //Real resolved function address, or NULL if this function represents a virtual function
    void* RealFunctionAddress;
    //Offset to the function pointer inside of the vtable, if bIsVirtualFunction is set
    unsigned int VirtualTableFunctionOffset;
};

//Union that either contains the fully-discovered function info, or the next address to analyze.
struct FunctionInfoStep {
    bool bIsDone;
    union {
        FunctionInfo FinalFunctionInfo;     // if bIsDone
        unsigned char* IntermediateAddress; // if !bIsDone
    };
    FunctionInfoStep(FunctionInfo FinalFunctionInfo) : bIsDone(true), FinalFunctionInfo(FinalFunctionInfo) {}
    FunctionInfoStep(unsigned char* IntermediateAddress) : bIsDone(false), IntermediateAddress(IntermediateAddress) {}
};

typedef void(*LogDebugMessageFunctionType)(const char*);

/** Sets up function used for debugging logging, if it's enabled by build configuration */
AA_API void SetDebugLoggingHook(LogDebugMessageFunctionType LogDebugMessage);

/**
 * Performs analysis of the provided function pointer, resolving details such as
 * real code pointer (excluding thunks), whenever it is a virtual function thunk,
 * and the offset to the virtual table if provided function is virtual
 *
 * @param FunctionPtr pointer to the function's code to analyze
 * @return information about the function
 */
AA_API FunctionInfo DiscoverFunction(unsigned char* FunctionPtr);

/**
 * Performs a single step of function analysis, stopping after following a single address.
 * This can be used to find the next thunk without following the entire chain.
 */
AA_API FunctionInfoStep DiscoverFunctionStep(unsigned char* FunctionPtr);
